// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/datapath/tunnel"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	"github.com/cilium/cilium/pkg/option"
)

// Cell provides a [Manager] for consumption with hive.
var Cell = cell.Module(
	"egressgateway",
	"Egress Gateway allows originating traffic from specific addresses",
	cell.Config(defaultConfig),
	cell.Config(defaultHAConfig),
	cell.Invoke(NewEgressGatewayManager),
	cell.Provide(newPolicyResource),
	cell.ProvidePrivate(
		newLeaseResource,
		egwTables.NewGatewayTable,
	),
	cell.Provide(statedb.RWTable[*egwTables.Gateway].ToTable),
	cell.Provide(func(dcfg *option.DaemonConfig) tunnel.EnablerOut {
		if !dcfg.EnableEgressGateway {
			return tunnel.EnablerOut{}
		}
		return tunnel.NewEnabler(true)
	}),
)
