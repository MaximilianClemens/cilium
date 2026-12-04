// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

// Package tables contains the StateDB tables exposed by the egress gateway.
package tables

import (
	"maps"
	"net/netip"
	"strconv"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
)

// GatewaysTableName is the name of the egress gateways table.
const GatewaysTableName = "egress-gateways"

// GatewayRole describes the role of the local node for an egress gateway.
type GatewayRole string

const (
	// GatewayRoleNone means that the local node does not act as gateway.
	GatewayRoleNone GatewayRole = "none"
	// GatewayRoleActive means that the local node is the active gateway. All
	// matching egress traffic leaves the cluster through the local node. The
	// status of the gateway tells why the local node is not able to forward
	// it, if that is the case.
	GatewayRoleActive GatewayRole = "active"
	// GatewayRoleStandby means that the local node is a candidate of a
	// highly available egress gateway, but not the active one.
	GatewayRoleStandby GatewayRole = "standby"
)

// Gateway is the state of a single egress gateway of a
// CiliumEgressGatewayPolicy, as seen from the local node.
type Gateway struct {
	// PolicyName is the name of the CiliumEgressGatewayPolicy.
	PolicyName string

	// Index is the position of the gateway within the policy.
	Index int

	// PolicyLabels are the labels of the CiliumEgressGatewayPolicy.
	PolicyLabels map[string]string

	// EgressIP is the egress IP configured in the policy. It is the zero
	// value when the policy does not specify an egress IP for the gateway.
	EgressIP netip.Addr

	// Mode is the high availability mode of the gateway. It is empty when
	// the gateway is not highly available.
	Mode string

	// Lease is the name of the lease used to elect the active node of a
	// highly available gateway.
	Lease string

	// ActiveNode is the name of the node which is currently acting as
	// gateway.
	ActiveNode string

	// GatewayIP is the IP of the node which is currently acting as gateway.
	GatewayIP netip.Addr

	// Role is the role of the local node for this gateway.
	Role GatewayRole

	// Interface is the name of the network interface of the local node the
	// egress IP is assigned to.
	Interface string

	// Status describes why the gateway is not operational, it is empty
	// otherwise.
	Status string
}

// GatewayKey is the primary key of the egress gateways table.
type GatewayKey struct {
	PolicyName string
	Index      int
}

// Key returns the StateDB key of the gateway.
func (k GatewayKey) Key() index.Key {
	return index.String(k.PolicyName + "/" + strconv.Itoa(k.Index))
}

// IsServing returns true if the local node is the active gateway and ready to
// forward the matching egress traffic.
func (g *Gateway) IsServing() bool {
	return g.Role == GatewayRoleActive && g.Status == ""
}

// Equal returns true if both gateways are the same.
func (g *Gateway) Equal(other *Gateway) bool {
	if g == nil || other == nil {
		return g == other
	}
	return g.PolicyName == other.PolicyName &&
		g.Index == other.Index &&
		maps.Equal(g.PolicyLabels, other.PolicyLabels) &&
		g.EgressIP == other.EgressIP &&
		g.Mode == other.Mode &&
		g.Lease == other.Lease &&
		g.ActiveNode == other.ActiveNode &&
		g.GatewayIP == other.GatewayIP &&
		g.Role == other.Role &&
		g.Interface == other.Interface &&
		g.Status == other.Status
}

// TableHeader implements statedb.TableWritable.
func (*Gateway) TableHeader() []string {
	return []string{
		"Policy",
		"Index",
		"EgressIP",
		"Mode",
		"ActiveNode",
		"GatewayIP",
		"Role",
		"Interface",
		"Lease",
		"Status",
	}
}

// TableRow implements statedb.TableWritable.
func (g *Gateway) TableRow() []string {
	showAddr := func(addr netip.Addr) string {
		if !addr.IsValid() {
			return ""
		}
		return addr.String()
	}

	return []string{
		g.PolicyName,
		strconv.Itoa(g.Index),
		showAddr(g.EgressIP),
		g.Mode,
		g.ActiveNode,
		showAddr(g.GatewayIP),
		string(g.Role),
		g.Interface,
		g.Lease,
		g.Status,
	}
}

var (
	gatewayKeyIndex = statedb.Index[*Gateway, GatewayKey]{
		Name: "key",
		FromObject: func(g *Gateway) index.KeySet {
			return index.NewKeySet(GatewayKey{PolicyName: g.PolicyName, Index: g.Index}.Key())
		},
		FromKey:    GatewayKey.Key,
		FromString: index.FromString,
		Unique:     true,
	}

	gatewayPolicyIndex = statedb.Index[*Gateway, string]{
		Name: "policy",
		FromObject: func(g *Gateway) index.KeySet {
			return index.NewKeySet(index.String(g.PolicyName))
		},
		FromKey:    index.String,
		FromString: index.FromString,
	}

	// GatewayByKey queries the egress gateways table by policy name and
	// gateway index.
	GatewayByKey = gatewayKeyIndex.Query

	// GatewaysByPolicy queries the egress gateways table by policy name.
	GatewaysByPolicy = gatewayPolicyIndex.Query
)

// NewGatewayTable creates the egress gateways table.
func NewGatewayTable(db *statedb.DB) (statedb.RWTable[*Gateway], error) {
	return statedb.NewTable(
		db,
		GatewaysTableName,
		gatewayKeyIndex,
		gatewayPolicyIndex,
	)
}
