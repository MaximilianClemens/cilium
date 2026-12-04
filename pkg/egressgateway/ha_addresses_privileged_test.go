// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/probes"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
	"github.com/cilium/cilium/pkg/time"
)

// findTestAddress returns the given address of the device, or nil if it is
// not assigned.
func findTestAddress(tb testing.TB, link netlink.Link, ip netip.Addr) *netlink.Addr {
	tb.Helper()

	family := netlink.FAMILY_V4
	if ip.Is6() {
		family = netlink.FAMILY_V6
	}

	addrs, err := safenetlink.AddrList(link, family)
	require.NoError(tb, err)
	for i := range addrs {
		if addrs[i].IPNet != nil && addrs[i].IPNet.IP.Equal(ip.AsSlice()) {
			return &addrs[i]
		}
	}
	return nil
}

func TestPrivilegedHAAddressOps(t *testing.T) {
	testutils.PrivilegedTest(t)

	tests := []struct {
		name string
		ip   netip.Addr
	}{
		{name: "IPv4", ip: netip.MustParseAddr("192.0.2.100")},
		{name: "IPv6", ip: netip.MustParseAddr("2001:db8::100")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.ip.Is6() {
				if err := probes.HaveIPv6Support(); err != nil {
					t.Skipf("IPv6 is not supported: %s", err)
				}
			}

			ns := netns.NewNetNS(t)
			require.NoError(t, ns.Do(func() error {
				ops := &netlinkAddressOps{}

				attrs := netlink.NewLinkAttrs()
				attrs.Name = "veth0"
				require.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "veth1"}))
				link, err := safenetlink.LinkByName("veth0")
				require.NoError(t, err)
				require.NoError(t, netlink.LinkSetUp(link))
				ifIndex := link.Attrs().Index

				// The address is assigned with a limited lifetime, and is not
				// preferred as source address.
				require.NoError(t, ops.ReplaceAddress(ifIndex, tt.ip, 30*time.Second))
				addr := findTestAddress(t, link, tt.ip)
				require.NotNil(t, addr, "address is not assigned")
				ones, bits := addr.Mask.Size()
				assert.Equal(t, tt.ip.BitLen(), ones)
				assert.Equal(t, tt.ip.BitLen(), bits)
				assert.LessOrEqual(t, addr.ValidLft, 30)
				assert.GreaterOrEqual(t, addr.ValidLft, 28)
				assert.Zero(t, addr.PreferedLft)
				assert.NotZero(t, addr.Flags&unix.IFA_F_DEPRECATED, "address is not deprecated")
				assert.Zero(t, addr.Flags&unix.IFA_F_PERMANENT, "address is permanent")
				assert.Zero(t, addr.Flags&unix.IFA_F_TENTATIVE, "address is tentative")

				// The address does not add a route to the main routing table.
				family := netlink.FAMILY_V4
				if tt.ip.Is6() {
					family = netlink.FAMILY_V6
				}
				routes, err := safenetlink.RouteListFiltered(family,
					&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
				require.NoError(t, err)
				for _, r := range routes {
					assert.False(t, r.Dst != nil && r.Dst.Contains(net.IP(tt.ip.AsSlice())),
						"unexpected route %s", r)
				}

				// The lifetime of an assigned address can be extended.
				require.NoError(t, ops.ReplaceAddress(ifIndex, tt.ip, 60*time.Second))
				addr = findTestAddress(t, link, tt.ip)
				require.NotNil(t, addr, "address is not assigned anymore")
				assert.LessOrEqual(t, addr.ValidLft, 60)
				assert.GreaterOrEqual(t, addr.ValidLft, 58)
				assert.Zero(t, addr.PreferedLft)
				assert.Zero(t, addr.Flags&unix.IFA_F_PERMANENT, "address is permanent")

				// An address is never assigned without a lifetime, as it would
				// stay forever.
				require.Error(t, ops.ReplaceAddress(ifIndex, tt.ip, 999*time.Millisecond))
				require.Error(t, ops.ReplaceAddress(ifIndex, tt.ip, 0))
				addr = findTestAddress(t, link, tt.ip)
				require.NotNil(t, addr, "address is not assigned anymore")
				assert.Zero(t, addr.Flags&unix.IFA_F_PERMANENT, "address is permanent")

				// The address can be removed, also when it is not assigned.
				require.NoError(t, ops.DeleteAddress(ifIndex, tt.ip))
				require.Nil(t, findTestAddress(t, link, tt.ip), "address is still assigned")
				require.NoError(t, ops.DeleteAddress(ifIndex, tt.ip))

				// The kernel removes the address on its own once the lifetime
				// has elapsed. This is what keeps a node which is not able to
				// reach the API server anymore, or whose agent has crashed,
				// from holding on to an egress IP.
				require.NoError(t, ops.ReplaceAddress(ifIndex, tt.ip, time.Second))
				require.NotNil(t, findTestAddress(t, link, tt.ip), "address is not assigned")
				assigned := true
				for deadline := time.Now().Add(10 * time.Second); assigned && time.Now().Before(deadline); {
					time.Sleep(100 * time.Millisecond)
					assigned = findTestAddress(t, link, tt.ip) != nil
				}
				assert.False(t, assigned, "address has not been removed by the kernel")

				// Removing an address from a device which is gone is not an
				// error.
				require.NoError(t, netlink.LinkDel(link))
				require.NoError(t, ops.DeleteAddress(ifIndex, tt.ip))
				require.Error(t, ops.ReplaceAddress(ifIndex, tt.ip, 30*time.Second))

				return nil
			}))
		})
	}
}

func TestPrivilegedHAEnsureDummyDevice(t *testing.T) {
	testutils.PrivilegedTest(t)

	ns := netns.NewNetNS(t)
	require.NoError(t, ns.Do(func() error {
		ops := &netlinkAddressOps{}
		name := defaults.EgressGatewayHADevice

		// The device is created and set up.
		ifIndex, err := ops.EnsureDummyDevice(name)
		require.NoError(t, err)
		link, err := safenetlink.LinkByName(name)
		require.NoError(t, err)
		assert.Equal(t, "dummy", link.Type())
		assert.Equal(t, link.Attrs().Index, ifIndex)
		assert.NotZero(t, link.Attrs().Flags&net.FlagUp, "device is down")

		// An existing device is reused.
		again, err := ops.EnsureDummyDevice(name)
		require.NoError(t, err)
		assert.Equal(t, ifIndex, again)

		// An existing device is set up again.
		require.NoError(t, netlink.LinkSetDown(link))
		again, err = ops.EnsureDummyDevice(name)
		require.NoError(t, err)
		assert.Equal(t, ifIndex, again)
		link, err = safenetlink.LinkByName(name)
		require.NoError(t, err)
		assert.NotZero(t, link.Attrs().Flags&net.FlagUp, "device is down")

		// The device holds the egress IPs.
		ip := netip.MustParseAddr("192.0.2.100")
		require.NoError(t, ops.ReplaceAddress(ifIndex, ip, 30*time.Second))
		require.NotNil(t, findTestAddress(t, link, ip), "address is not assigned")

		// The device is created again after it has been removed.
		require.NoError(t, netlink.LinkDel(link))
		_, err = ops.EnsureDummyDevice(name)
		require.NoError(t, err)
		link, err = safenetlink.LinkByName(name)
		require.NoError(t, err)
		assert.Equal(t, "dummy", link.Type())
		assert.Nil(t, findTestAddress(t, link, ip), "address is still assigned")

		return nil
	}))
}
