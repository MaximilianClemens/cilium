// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

//go:build linux

package linux

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/script"
	"github.com/cilium/hive/script/scripttest"
	"github.com/cilium/statedb"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestPrivilegedDevicesControllerScript(t *testing.T) {
	testutils.PrivilegedTest(t)

	setup := func(t testing.TB, args []string) *script.Engine {
		var err error

		// Run the test in a new network namespace.
		origNS := netns.None()
		newNS := netns.None()
		runtime.LockOSThread()
		t.Cleanup(func() {
			if origNS.IsOpen() {
				netns.Set(origNS)
				origNS.Close()
			}
			if newNS.IsOpen() {
				newNS.Close()
			}
			runtime.UnlockOSThread()
		})
		origNS, err = netns.Get()
		assert.NoError(t, err)
		newNS, err = netns.New()
		assert.NoError(t, err)

		h := hive.New(
			DevicesControllerCell,
			cell.Provide(func() (*netlinkFuncs, error) {
				// Provide the normal netlink interface, restricted to the test network namespace.
				return makeNetlinkFuncs()
			}),
		)

		log := hivetest.Logger(t)
		t.Cleanup(func() {
			assert.NoError(t, h.Stop(log, context.TODO()))
		})

		// Parse the shebang arguments in the script.
		flags := pflag.NewFlagSet("", pflag.ContinueOnError)
		h.RegisterFlags(flags)
		require.NoError(t, flags.Parse(args), "flags.Parse")

		cmds, err := h.ScriptCommands(log)
		require.NoError(t, err, "ScriptCommands")
		maps.Insert(cmds, maps.All(script.DefaultCmds()))

		return &script.Engine{
			Cmds: cmds,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	scripttest.Test(t,
		ctx,
		setup,
		[]string{"PATH=" + os.Getenv("PATH")},
		"testdata/device-*.txtar")
}

func TestDevicesController_Restarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		db           *statedb.DB
		devicesTable statedb.Table[*tables.Device]
	)

	// Is this the first subscription?
	var first atomic.Bool
	first.Store(true)

	funcs := netlinkFuncs{
		AddrList: func(link netlink.Link, family int) ([]netlink.Addr, error) {
			return nil, nil
		},

		Close: func() error {
			return nil
		},

		LinkList: func() ([]netlink.Link, error) {
			if first.Load() {
				// On first round we create a stale device that should get flushed
				// from the devices table.
				return []netlink.Link{&netlink.Dummy{
					LinkAttrs: netlink.LinkAttrs{
						Index:        2,
						Name:         "stale",
						HardwareAddr: []byte{2, 3, 4, 5, 6, 7},
					},
				}}, nil
			}
			return nil, nil
		},

		NeighList: func(linkIndex, family int) ([]netlink.Neigh, error) { return nil, nil },

		RouteListFiltered: func(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error) {
			return nil, nil
		},

		RouteSubscribe: func(ch chan<- netlink.RouteUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				if !first.Load() {
					_, ipn, _ := net.ParseCIDR("1.2.3.0/24")
					select {
					case <-done:
					case ch <- netlink.RouteUpdate{
						Type: unix.RTM_NEWROUTE,
						Route: netlink.Route{
							LinkIndex: 1,
							Table:     unix.RT_TABLE_DEFAULT,
							Scope:     unix.RT_SCOPE_SITE,
							Dst:       ipn,
						},
					}:
					}
				}
				<-done
			}()
			return nil
		},
		AddrSubscribe: func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				if !first.Load() {
					_, ipn, _ := net.ParseCIDR("1.2.3.4/24")
					select {
					case <-done:
					case ch <- netlink.AddrUpdate{
						LinkAddress: *ipn,
						LinkIndex:   1,
						NewAddr:     true,
					}:
					}
				}
				<-done
			}()
			return nil
		},
		LinkSubscribe: func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				if first.Load() {
					// Simulate a netlink socket failure on the first subscription round
					errorCallback(errors.New("first"))
					first.Store(false)
				} else {
					select {
					case <-done:
					case ch <- netlink.LinkUpdate{
						IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Index: 1}},
						Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
						Link: &netlink.Dummy{
							LinkAttrs: netlink.LinkAttrs{
								Index:        1,
								Name:         "dummy",
								HardwareAddr: []byte{1, 2, 3, 4, 5, 6},
							},
						},
					}:
					}
				}
				<-done
			}()
			return nil
		},
		NeighSubscribe: func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				if !first.Load() {
					select {
					case <-done:
					case ch <- netlink.NeighUpdate{
						Type: unix.RTM_NEWNEIGH,
						Neigh: netlink.Neigh{
							LinkIndex:    1,
							IP:           net.ParseIP("1.2.3.4"),
							HardwareAddr: []byte{1, 2, 3, 4, 5, 6},
						},
					}:
					}
				}
				<-done
			}()
			return nil
		},
	}

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	h := hive.New(
		DevicesControllerCell,
		cell.Provide(func() *netlinkFuncs { return &funcs }),
		cell.Invoke(func(db_ *statedb.DB, devicesTable_ statedb.Table[*tables.Device]) {
			db = db_
			devicesTable = devicesTable_
		}))

	err := h.Start(tlog, ctx)
	assert.NoError(t, err)

	for {
		rxn := db.ReadTxn()
		iter, invalidated := devicesTable.AllWatch(rxn)
		devs := statedb.Collect(iter)

		// We expect the 'stale' device to have been flushed by the restart
		// and for the 'dummy' to have appeared.
		if len(devs) == 1 && devs[0].Name == "dummy" {
			break
		}

		select {
		case <-ctx.Done():
			rxn.WriteJSON(os.Stdout)
			t.Fatalf("Test timed out while waiting for device, last seen: %v", devs)
		case <-invalidated:
		}
	}

	err = h.Stop(tlog, ctx)
	assert.NoError(t, err)

}

const (
	// refreshTestIndex is the index of the device under test.
	refreshTestIndex = 1
	// refreshMarkerIndex is the index of the device used to wait for the
	// controller, see devicesControllerUpdates.sync.
	refreshMarkerIndex = 2
)

// devicesControllerUpdates runs the devices controller against the address
// and route updates sent by a test.
type devicesControllerUpdates struct {
	t   *testing.T
	ctx context.Context

	db         *statedb.DB
	devices    statedb.Table[*tables.Device]
	routeTable statedb.Table[*tables.Route]

	// The updates sent to these channels are forwarded to the controller.
	addrs  chan netlink.AddrUpdate
	routes chan netlink.RouteUpdate

	// markers is the number of addresses of the marker device.
	markers int
}

// newDevicesControllerUpdates starts the devices controller with the device
// under test, which has the given flags.
func newDevicesControllerUpdates(t *testing.T, ctx context.Context, rawFlags uint32) *devicesControllerUpdates {
	f := &devicesControllerUpdates{
		t:      t,
		ctx:    ctx,
		addrs:  make(chan netlink.AddrUpdate),
		routes: make(chan netlink.RouteUpdate),
	}

	funcs := netlinkFuncs{
		AddrList: func(link netlink.Link, family int) ([]netlink.Addr, error) {
			return nil, nil
		},

		Close: func() error {
			return nil
		},

		LinkList: func() ([]netlink.Link, error) {
			return []netlink.Link{
				&netlink.Dummy{
					LinkAttrs: netlink.LinkAttrs{
						Index:        refreshTestIndex,
						Name:         "test",
						HardwareAddr: []byte{1, 2, 3, 4, 5, 6},
						RawFlags:     rawFlags,
					},
				},
				&netlink.Dummy{
					LinkAttrs: netlink.LinkAttrs{
						Index:        refreshMarkerIndex,
						Name:         "marker",
						HardwareAddr: []byte{2, 3, 4, 5, 6, 7},
					},
				},
			}, nil
		},

		NeighList: func(linkIndex, family int) ([]netlink.Neigh, error) { return nil, nil },

		RouteListFiltered: func(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error) {
			return nil, nil
		},

		RouteSubscribe: func(ch chan<- netlink.RouteUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				for {
					select {
					case <-done:
						return
					case u := <-f.routes:
						select {
						case <-done:
							return
						case ch <- u:
						}
					}
				}
			}()
			return nil
		},
		AddrSubscribe: func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				for {
					select {
					case <-done:
						return
					case u := <-f.addrs:
						select {
						case <-done:
							return
						case ch <- u:
						}
					}
				}
			}()
			return nil
		},
		LinkSubscribe: func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				<-done
			}()
			return nil
		},
		NeighSubscribe: func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, errorCallback func(error)) error {
			go func() {
				defer close(ch)
				<-done
			}()
			return nil
		},
	}

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	h := hive.New(
		DevicesControllerCell,
		cell.Provide(func() *netlinkFuncs { return &funcs }),
		cell.Invoke(func(db *statedb.DB, devices statedb.Table[*tables.Device], routes statedb.Table[*tables.Route]) {
			f.db = db
			f.devices = devices
			f.routeTable = routes
		}))

	require.NoError(t, h.Start(tlog, ctx))
	t.Cleanup(func() {
		assert.NoError(t, h.Stop(tlog, context.Background()))
	})

	f.waitDevice(refreshTestIndex, "the device", func(dev *tables.Device) bool { return dev.Name == "test" })

	return f
}

func (f *devicesControllerUpdates) sendAddr(u netlink.AddrUpdate) {
	f.t.Helper()
	select {
	case f.addrs <- u:
	case <-f.ctx.Done():
		f.t.Fatal("Test timed out while sending an address update")
	}
}

func (f *devicesControllerUpdates) sendRoute(u netlink.RouteUpdate) {
	f.t.Helper()
	select {
	case f.routes <- u:
	case <-f.ctx.Done():
		f.t.Fatal("Test timed out while sending a route update")
	}
}

// waitDevice waits until the given device fulfills the condition and returns
// its revision.
func (f *devicesControllerUpdates) waitDevice(index int, what string, cond func(dev *tables.Device) bool) statedb.Revision {
	f.t.Helper()
	for {
		dev, rev, watch, found := f.devices.GetWatch(f.db.ReadTxn(), tables.DeviceByIndex(index))
		if found && cond(dev) {
			return rev
		}
		select {
		case <-f.ctx.Done():
			f.t.Fatalf("Test timed out while waiting for %s, last seen: %v", what, dev)
		case <-watch:
		}
	}
}

// waitRoutes waits until the device under test has the given number of
// routes.
func (f *devicesControllerUpdates) waitRoutes(count int) {
	f.t.Helper()
	for {
		routes, watch := f.routeTable.ListWatch(f.db.ReadTxn(), tables.RoutesByLinkIndex(refreshTestIndex))
		if len(statedb.Collect(routes)) == count {
			return
		}
		select {
		case <-f.ctx.Done():
			f.t.Fatalf("Test timed out while waiting for the device to have %d routes", count)
		case <-watch:
		}
	}
}

// sync waits until the controller has processed all the address updates sent
// so far, by sending one more for another device and waiting for it to show
// up.
func (f *devicesControllerUpdates) sync() {
	f.t.Helper()
	f.markers++
	f.sendAddr(netlink.AddrUpdate{
		LinkAddress: net.IPNet{IP: net.IPv4(192, 0, 2, byte(f.markers)), Mask: net.CIDRMask(32, 32)},
		LinkIndex:   refreshMarkerIndex,
		NewAddr:     true,
	})
	f.waitDevice(refreshMarkerIndex, "the marker address", func(dev *tables.Device) bool {
		return len(dev.Addrs) == f.markers
	})
}

// device returns the device under test and its revision.
func (f *devicesControllerUpdates) device() (*tables.Device, statedb.Revision) {
	f.t.Helper()
	dev, rev, found := f.devices.Get(f.db.ReadTxn(), tables.DeviceByIndex(refreshTestIndex))
	require.True(f.t, found, "device not found")
	return dev, rev
}

// addrUpdate returns an update for the address of the device under test.
func (f *devicesControllerUpdates) addrUpdate(flags int, validLft int) netlink.AddrUpdate {
	return netlink.AddrUpdate{
		LinkAddress: net.IPNet{IP: net.IPv4(198, 51, 100, 1), Mask: net.CIDRMask(32, 32)},
		LinkIndex:   refreshTestIndex,
		Flags:       flags,
		Scope:       unix.RT_SCOPE_UNIVERSE,
		ValidLft:    validLft,
		NewAddr:     true,
	}
}

// TestDevicesController_AddressRefresh checks that a device is only updated
// when its addresses change, and not when the kernel merely reports that the
// lifetime of an address has been extended.
func TestDevicesController_AddressRefresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	f := newDevicesControllerUpdates(t, ctx, 0)

	revision := func() statedb.Revision {
		t.Helper()
		_, rev := f.device()
		return rev
	}
	hasAddr := func(deprecated bool) func(dev *tables.Device) bool {
		return func(dev *tables.Device) bool {
			return len(dev.Addrs) == 1 &&
				dev.Addrs[0].Addr.String() == "198.51.100.1" &&
				dev.Addrs[0].Deprecated == deprecated
		}
	}

	// A new address updates the device.
	f.sendAddr(f.addrUpdate(unix.IFA_F_DEPRECATED, 10))
	rev := f.waitDevice(refreshTestIndex, "the address", hasAddr(true))

	// Extending the lifetime of the address does not.
	for range 3 {
		f.sendAddr(f.addrUpdate(unix.IFA_F_DEPRECATED, 10))
		f.sync()
		require.Equal(t, rev, revision(), "device updated by an address refresh")
	}

	// A change of the address does.
	f.sendAddr(f.addrUpdate(0, 10))
	newRev := f.waitDevice(refreshTestIndex, "the updated address", hasAddr(false))
	require.Greater(t, newRev, rev, "device not updated by an address change")
	rev = newRev

	f.sendAddr(f.addrUpdate(0, 20))
	f.sync()
	require.Equal(t, rev, revision(), "device updated by an address refresh")

	// Removing the address does as well, but only once.
	removed := f.addrUpdate(0, 0)
	removed.NewAddr = false
	f.sendAddr(removed)
	newRev = f.waitDevice(refreshTestIndex, "the removal of the address", func(dev *tables.Device) bool {
		return len(dev.Addrs) == 0
	})
	require.Greater(t, newRev, rev, "device not updated by the removal of an address")
	rev = newRev

	f.sendAddr(removed)
	f.sync()
	require.Equal(t, rev, revision(), "device updated by the removal of an unknown address")
}

// TestDevicesController_AddressRefreshSelection checks that the viability of
// a selected device is still rechecked when the kernel reports that the
// lifetime of one of its addresses has been extended, although the device is
// not updated for it.
func TestDevicesController_AddressRefreshSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	f := newDevicesControllerUpdates(t, ctx, unix.IFF_UP)

	routeUpdate := func(msgType uint16) netlink.RouteUpdate {
		return netlink.RouteUpdate{
			Type: msgType,
			Route: netlink.Route{
				LinkIndex: refreshTestIndex,
				Table:     unix.RT_TABLE_MAIN,
				Family:    unix.AF_INET,
				Scope:     unix.RT_SCOPE_LINK,
				Dst:       &net.IPNet{IP: net.IPv4(198, 51, 100, 0), Mask: net.CIDRMask(24, 32)},
			},
		}
	}
	selected := func(selected bool) func(dev *tables.Device) bool {
		return func(dev *tables.Device) bool {
			return len(dev.Addrs) == 1 && dev.Selected == selected
		}
	}

	// The device is selected once it has an address and a route.
	f.sendRoute(routeUpdate(unix.RTM_NEWROUTE))
	f.waitRoutes(1)
	f.sendAddr(f.addrUpdate(0, 10))
	f.waitDevice(refreshTestIndex, "the device to be selected", selected(true))

	// A selected device is not rechecked when it loses its routes.
	f.sendRoute(routeUpdate(unix.RTM_DELROUTE))
	f.waitRoutes(0)
	dev, _ := f.device()
	require.True(t, dev.Selected, "device not selected anymore after a route update")

	// It is the next time one of its addresses is reported, even if the
	// address itself has not changed.
	f.sendAddr(f.addrUpdate(0, 10))
	f.waitDevice(refreshTestIndex, "the device not to be selected anymore", selected(false))
}
