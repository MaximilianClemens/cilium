// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

// haStatusBindDelayed is the status of an egress IP which is not assigned to
// the active node yet, see bindNotBeforeLocked.
const haStatusBindDelayed = "egress IP is not assigned yet: its previous gateway node may still be using it"

// haAddressOps are the operations used to assign the egress IPs of highly
// available gateways to the devices of the local node.
type haAddressOps interface {
	// EnsureDummyDevice makes sure that a dummy device with the given name
	// exists and is up. It returns the index of the device.
	EnsureDummyDevice(name string) (int, error)

	// ReplaceAddress assigns the address to the device with the given
	// lifetime, or updates the lifetime if the address is already assigned.
	// The address is removed by the kernel once the lifetime has elapsed.
	ReplaceAddress(ifIndex int, addr netip.Addr, lifetime time.Duration) error

	// DeleteAddress removes the address from the device. It is not an error
	// if the address is not assigned.
	DeleteAddress(ifIndex int, addr netip.Addr) error
}

// netlinkAddressOps implements haAddressOps on top of netlink.
type netlinkAddressOps struct{}

func (*netlinkAddressOps) EnsureDummyDevice(name string) (int, error) {
	link, err := safenetlink.LinkByName(name)
	if err != nil {
		if _, notFound := errors.AsType[netlink.LinkNotFoundError](err); !notFound {
			return 0, fmt.Errorf("failed to look up device %s: %w", name, err)
		}

		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil && !errors.Is(err, unix.EEXIST) {
			return 0, fmt.Errorf("failed to create device %s: %w", name, err)
		}

		link, err = safenetlink.LinkByName(name)
		if err != nil {
			return 0, fmt.Errorf("failed to look up device %s: %w", name, err)
		}
	}

	if link.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(link); err != nil {
			return 0, fmt.Errorf("failed to set device %s up: %w", name, err)
		}
	}

	return link.Attrs().Index, nil
}

// haNetlinkAddr returns the netlink representation of a host address.
func haNetlinkAddr(ifIndex int, addr netip.Addr) *netlink.Addr {
	addr = addr.Unmap()
	return &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   addr.AsSlice(),
			Mask: net.CIDRMask(addr.BitLen(), addr.BitLen()),
		},
		LinkIndex: ifIndex,
	}
}

func (*netlinkAddressOps) ReplaceAddress(ifIndex int, addr netip.Addr, lifetime time.Duration) error {
	nlAddr := haNetlinkAddr(ifIndex, addr)

	// An address without a valid lifetime is permanent. This must never
	// happen, as the address has to disappear even if the agent does not
	// get the chance to remove it.
	nlAddr.ValidLft = int(lifetime / time.Second)
	if nlAddr.ValidLft < 1 {
		return fmt.Errorf("lifetime %s of address %s is too short", lifetime, addr)
	}

	// A preferred lifetime of zero marks the address as deprecated, which
	// keeps it from being picked as source address by the node itself.
	nlAddr.PreferedLft = 0

	if addr.Is6() {
		// The address is known to be free: the previous owner has given it
		// up or its lease has expired. Skipping duplicate address detection
		// makes the address usable right away.
		//
		// No route is added for the address to the main routing table, as
		// such a route would influence the choice of the device the address
		// is assigned to.
		nlAddr.Flags = unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE
	}

	return netlink.AddrReplace(nil, nlAddr)
}

func (*netlinkAddressOps) DeleteAddress(ifIndex int, addr netip.Addr) error {
	err := netlink.AddrDel(nil, haNetlinkAddr(ifIndex, addr))
	if err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENXIO) {
		return err
	}
	return nil
}

// haBinding is an egress IP assigned to a device of the local node.
type haBinding struct {
	addr    netip.Addr
	ifName  string
	ifIndex int

	// leaseName is the name of the lease the egress IP is assigned under.
	leaseName string

	// validUntil is the point in time at which the kernel removes the egress
	// IP from the device, unless its lifetime is extended before.
	validUntil time.Time
}

// addressLifetime returns the lifetime of the egress IPs of a group whose
// lease has last been renewed at the given point in time. The lifetime ends
// before another node is able to acquire the lease.
func (ha *haManager) addressLifetime(renewStart time.Time) time.Duration {
	if renewStart.IsZero() {
		return 0
	}
	return ha.config.EgressGatewayHALeaseDuration - ha.addressLifetimeMargin - time.Since(renewStart)
}

// syncBindingsLocked assigns the egress IPs of the groups the local node is
// the active gateway for, refreshes their lifetime and removes all the
// other ones. It returns true if the outcome differs from the previous one.
func (ha *haManager) syncBindingsLocked() bool {
	type desiredBinding struct {
		addr    *haAddress
		elector *haElector
	}

	desired := make(map[netip.Addr]desiredBinding)
	for _, g := range ha.groups {
		e := ha.electors[g.leaseName]
		if e == nil || !e.leading {
			continue
		}

		for ip, addr := range g.addrs {
			desired[ip] = desiredBinding{addr: addr, elector: e}
		}
	}

	changed := false

	// Remove the addresses first: the device may have been set up again. An
	// address which has moved to another group is removed as well, even if
	// the local node is the active node of both groups: it is not covered by
	// the lease it has been assigned under anymore.
	for ip, b := range ha.bindings {
		d, ok := desired[ip]
		if ok && d.elector.leaseName == b.leaseName && ha.addressLifetime(d.elector.renewStart) >= time.Second &&
			d.addr.ifErr == "" && d.addr.ifIndex == b.ifIndex {
			continue
		}
		ha.unbindLocked(b)
		changed = true
	}

	for ip, d := range desired {
		prev, prevErr := ha.bindings[ip], d.addr.bindErr

		d.addr.bindErr = ha.bindLocked(d.addr, d.elector)

		if ha.bindings[ip] != prev || d.addr.bindErr != prevErr {
			changed = true
		}
	}

	for ip := range ha.bindErrs {
		if _, ok := desired[ip]; !ok {
			delete(ha.bindErrs, ip)
		}
	}

	now := time.Now()
	for leaseName, until := range ha.unremoved {
		if !now.Before(until) {
			delete(ha.unremoved, leaseName)
		}
	}

	return changed
}

// bindLocked assigns an egress IP to a device of the local node, or extends
// its lifetime if it is already assigned. The local node is the active node
// of the group of the egress IP, according to the given election. It returns
// the reason why the egress IP could not be assigned, if any.
func (ha *haManager) bindLocked(addr *haAddress, e *haElector) string {
	ip := addr.addr

	if ha.addressLifetime(e.renewStart) < time.Second {
		// The lease has not been renewed for too long to safely keep the
		// address. It is assigned again on the next renewal.
		return "egress IP is not assigned: the lease is about to expire"
	}

	if addr.ifErr != "" {
		return addr.ifErr
	}
	ifName, ifIndex := addr.ifName, addr.ifIndex

	// A binding to another device or under another lease has been removed by
	// the caller.
	b := ha.bindings[ip]

	if b == nil && time.Now().Before(ha.bindNotBeforeLocked(ip, e)) {
		// The next renewal of the lease tries again.
		return haStatusBindDelayed
	}

	// The lifetime is computed right before it is applied: it is relative to
	// the point in time at which the kernel processes the request.
	now := time.Now()
	lifetime := ha.addressLifetime(e.renewStart)
	if err := ha.addressOps.ReplaceAddress(ifIndex, ip, lifetime); err != nil {
		reason := fmt.Sprintf("failed to assign egress IP to %s: %s", ifName, err)

		// The next renewal of the lease tries again: only log the error once.
		if ha.bindErrs[ip] != reason {
			ha.bindErrs[ip] = reason
			ha.logger.Error("Failed to assign egress IP",
				logfields.Error, err,
				logfields.EgressIP, ip,
				logfields.Device, ifName,
			)
		}

		if b != nil {
			ha.unbindLocked(b)
		}
		return reason
	}
	delete(ha.bindErrs, ip)

	if b != nil {
		b.validUntil = now.Add(lifetime)
		return ""
	}

	ha.bindings[ip] = &haBinding{
		addr:       ip,
		ifName:     ifName,
		ifIndex:    ifIndex,
		leaseName:  e.leaseName,
		validUntil: now.Add(lifetime),
	}

	ha.logger.Info("Assigned egress IP",
		logfields.EgressIP, ip,
		logfields.Device, ifName,
		logfields.Mode, addr.mode,
	)

	return ""
}

// unbindLocked removes an egress IP from the local node.
func (ha *haManager) unbindLocked(b *haBinding) {
	delete(ha.bindings, b.addr)

	// The address expires on its own if it can't be removed.
	if err := ha.addressOps.DeleteAddress(b.ifIndex, b.addr); err != nil {
		ha.logger.Warn("Failed to remove egress IP, it is going to expire shortly",
			logfields.Error, err,
			logfields.EgressIP, b.addr,
			logfields.Device, b.ifName,
		)

		// The lease must not be released for as long as the address is
		// assigned, see release.
		if b.validUntil.After(ha.unremoved[b.leaseName]) {
			ha.unremoved[b.leaseName] = b.validUntil
		}
		return
	}

	ha.logger.Info("Removed egress IP",
		logfields.EgressIP, b.addr,
		logfields.Device, b.ifName,
	)
}
