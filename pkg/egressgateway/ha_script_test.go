// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync/atomic"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/script"
	"github.com/cilium/statedb"
	"k8s.io/apimachinery/pkg/runtime"
	k8sTesting "k8s.io/client-go/testing"

	"github.com/cilium/cilium/pkg/datapath/gneigh"
	"github.com/cilium/cilium/pkg/datapath/tables"
	k8sFake "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/time"
)

// fakeDummyIfindex is the index of the first dummy device created by
// fakeAddressOps.
const fakeDummyIfindex = 1000

// haTestCell replaces the parts of the highly available egress gateways which
// touch the system with fakes, and provides the script commands to inspect
// them.
var haTestCell = cell.Group(
	cell.Provide(
		newFakeAddressOps,
		func(ops *fakeAddressOps) haAddressOps { return ops },
		newFakeAnnouncer,
		func(announcer *fakeAnnouncer) gneigh.Sender { return announcer },
		newLeaseFailures,
		haScriptCommands,
	),
)

// leaseFailures makes the updates of leases fail on demand, as if the API
// server was not reachable.
type leaseFailures struct {
	enabled atomic.Bool
}

func newLeaseFailures(fc *k8sFake.FakeClientset) *leaseFailures {
	f := &leaseFailures{}
	fc.KubernetesFakeClientset.PrependReactor("update", "leases",
		func(k8sTesting.Action) (bool, runtime.Object, error) {
			if f.enabled.Load() {
				return true, nil, errors.New("the API server is not reachable")
			}
			return false, nil, nil
		})
	return f
}

type fakeAddressKey struct {
	ifIndex int
	addr    netip.Addr
}

// fakeAddressOps is an implementation of haAddressOps which keeps the
// addresses in memory.
type fakeAddressOps struct {
	mu lock.Mutex

	// dummies are the dummy devices by name.
	dummies map[string]int

	// addrs are the assigned addresses, together with the lifetime they have
	// last been assigned with.
	addrs map[fakeAddressKey]time.Duration

	// ensureErr is returned by EnsureDummyDevice when set.
	ensureErr error

	// replaceErr is returned by ReplaceAddress when set.
	replaceErr error
}

func newFakeAddressOps() *fakeAddressOps {
	return &fakeAddressOps{
		dummies: make(map[string]int),
		addrs:   make(map[fakeAddressKey]time.Duration),
	}
}

func (f *fakeAddressOps) EnsureDummyDevice(name string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.ensureErr != nil {
		return 0, f.ensureErr
	}

	ifIndex, ok := f.dummies[name]
	if !ok {
		ifIndex = fakeDummyIfindex + len(f.dummies)
		f.dummies[name] = ifIndex
	}
	return ifIndex, nil
}

func (f *fakeAddressOps) ReplaceAddress(ifIndex int, addr netip.Addr, lifetime time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.replaceErr != nil {
		return f.replaceErr
	}
	if lifetime < time.Second {
		return fmt.Errorf("lifetime %s of address %s is too short", lifetime, addr)
	}

	f.addrs[fakeAddressKey{ifIndex: ifIndex, addr: addr}] = lifetime
	return nil
}

func (f *fakeAddressOps) DeleteAddress(ifIndex int, addr netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.addrs, fakeAddressKey{ifIndex: ifIndex, addr: addr})
	return nil
}

// failDummyDevices makes EnsureDummyDevice fail, as if the kernel was not
// able to create dummy devices.
func (f *fakeAddressOps) failDummyDevices(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.ensureErr = nil
	if fail {
		f.ensureErr = errors.New("dummy devices are not supported")
	}
}

// assigned returns the assigned addresses with their lifetime.
func (f *fakeAddressOps) assigned() map[fakeAddressKey]time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()

	addrs := make(map[fakeAddressKey]time.Duration, len(f.addrs))
	maps.Copy(addrs, f.addrs)
	return addrs
}

// deviceName returns the name of the dummy device with the given index.
func (f *fakeAddressOps) deviceName(ifIndex int) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for name, idx := range f.dummies {
		if idx == ifIndex {
			return name, true
		}
	}
	return "", false
}

// fakeAnnouncer is an implementation of gneigh.Sender which counts the
// announcements instead of sending them.
type fakeAnnouncer struct {
	mu lock.Mutex

	// announcements is the number of announcements by kind, interface name
	// and address.
	announcements map[string]int
}

func newFakeAnnouncer() *fakeAnnouncer {
	return &fakeAnnouncer{
		announcements: make(map[string]int),
	}
}

func (f *fakeAnnouncer) record(kind string, iface gneigh.Interface, ip netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.announcements[fmt.Sprintf("type=%s address=%s device=%s", kind, ip, iface.Name())]++
}

func (f *fakeAnnouncer) SendArp(iface gneigh.Interface, ip netip.Addr, srcHW net.HardwareAddr) error {
	if !ip.Is4() {
		return fmt.Errorf("can't send gratuitous ARP for %s", ip)
	}
	f.record("arp", iface, ip)
	return nil
}

func (f *fakeAnnouncer) SendNd(iface gneigh.Interface, ip netip.Addr, srcHW net.HardwareAddr) error {
	if !ip.Is6() {
		return fmt.Errorf("can't send neighbor advertisement for %s", ip)
	}
	f.record("nd", iface, ip)
	return nil
}

func (f *fakeAnnouncer) NewArpSender(iface gneigh.Interface) (gneigh.ArpSender, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeAnnouncer) NewNdSender(iface gneigh.Interface) (gneigh.NdSender, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeAnnouncer) InterfaceByIndex(idx int) (gneigh.Interface, error) {
	return gneigh.InterfaceFromNetInterface(&net.Interface{
		Index:        idx,
		Name:         "ifindex" + strconv.Itoa(idx),
		HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, byte(idx)},
	}), nil
}

// lines returns the announcements and how often they have been sent.
func (f *fakeAnnouncer) lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	lines := make([]string, 0, len(f.announcements))
	for announcement, count := range f.announcements {
		lines = append(lines, fmt.Sprintf("%s count=%d", announcement, count))
	}
	slices.Sort(lines)
	return lines
}

type haScriptParams struct {
	cell.In

	DB            *statedb.DB
	DeviceTable   statedb.Table[*tables.Device]
	AddressOps    *fakeAddressOps
	Announcer     *fakeAnnouncer
	LeaseFailures *leaseFailures
}

func haScriptCommands(p haScriptParams) hive.ScriptCmdsOut {
	return hive.NewScriptCmds(map[string]script.Cmd{
		"egress/ha-addresses":       haAddressesDump(p),
		"egress/ha-announcements":   haAnnouncementsDump(p),
		"egress/ha-device-failures": haDeviceFailures(p),
		"egress/ha-lease-failures":  haLeaseFailures(p),
	})
}

// writeLines writes the lines to the given file, or to the log of the script
// if there is none.
func writeLines(s *script.State, args []string, lines []string) error {
	out := s.LogWriter()
	if len(args) > 0 {
		f, err := os.Create(s.Path(args[0]))
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}

	for _, line := range lines {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	return nil
}

func haAddressesDump(p haScriptParams) script.Cmd {
	return script.Command(
		script.CmdUsage{
			Summary: "Dump the egress IPs assigned by the highly available egress gateways",
			Args:    "(output file)",
			Detail: []string{
				"This dumps the egress IPs assigned to the devices of the node",
				"either to stdout or to a file, one per line.",
				"For example: address=192.0.2.1 device=eth0",
			},
		},
		func(s *script.State, args ...string) (script.WaitFunc, error) {
			return func(s *script.State) (stdout string, stderr string, err error) {
				txn := p.DB.ReadTxn()

				var lines []string
				for key := range p.AddressOps.assigned() {
					name, found := p.AddressOps.deviceName(key.ifIndex)
					if !found {
						name = "ifindex" + strconv.Itoa(key.ifIndex)
						if dev, _, ok := p.DeviceTable.Get(txn, tables.DeviceByIndex(key.ifIndex)); ok {
							name = dev.Name
						}
					}
					lines = append(lines, fmt.Sprintf("address=%s device=%s", key.addr, name))
				}
				slices.Sort(lines)

				return "", "", writeLines(s, args, lines)
			}, nil
		},
	)
}

func haAnnouncementsDump(p haScriptParams) script.Cmd {
	return script.Command(
		script.CmdUsage{
			Summary: "Dump the announcements sent by the highly available egress gateways",
			Args:    "(output file)",
			Detail: []string{
				"This dumps the gratuitous ARP and neighbor advertisement packets",
				"sent for the egress IPs either to stdout or to a file, together",
				"with how often each of them has been sent.",
				"For example: type=arp address=192.0.2.1 device=ifindex2 count=3",
			},
		},
		func(s *script.State, args ...string) (script.WaitFunc, error) {
			return func(s *script.State) (stdout string, stderr string, err error) {
				return "", "", writeLines(s, args, p.Announcer.lines())
			}, nil
		},
	)
}

func haDeviceFailures(p haScriptParams) script.Cmd {
	return script.Command(
		script.CmdUsage{
			Summary: "Make setting up the device of the highly available egress gateways in BGP mode fail",
			Args:    "(on|off)",
			Detail: []string{
				"While turned on, the device the egress IPs are assigned to in",
				"BGP mode can't be set up, as if the kernel was not able to",
				"create dummy devices.",
			},
		},
		func(s *script.State, args ...string) (script.WaitFunc, error) {
			if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
				return nil, script.ErrUsage
			}
			p.AddressOps.failDummyDevices(args[0] == "on")
			return nil, nil
		},
	)
}

func haLeaseFailures(p haScriptParams) script.Cmd {
	return script.Command(
		script.CmdUsage{
			Summary: "Make the updates of the leases of the highly available egress gateways fail",
			Args:    "(on|off)",
			Detail: []string{
				"While turned on, the leases can't be acquired, renewed or released,",
				"as if the API server was not reachable.",
			},
		},
		func(s *script.State, args ...string) (script.WaitFunc, error) {
			if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
				return nil, script.ErrUsage
			}
			p.LeaseFailures.enabled.Store(args[0] == "on")
			return nil, nil
		},
	)
}
