// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"context"
	"net/netip"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	iputil "github.com/cilium/cilium/pkg/ip"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTypes "github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

// The egress gateways table is initialized together with the outcome of the
// first reconciliation: its readers are able to tell a node which does not
// have any gateway from a node which does not know its gateways yet.
func TestGatewayTableInitialization(t *testing.T) {
	logger := hivetest.Logger(t)

	policies := make(fakeResource[*Policy])
	nodes := make(fakeResource[*v2.CiliumNode])
	endpoints := make(fakeResource[*k8sTypes.CiliumEndpoint])

	db := statedb.New()
	gatewayTable, err := egwTables.NewGatewayTable(db)
	require.NoError(t, err)

	lifecycle := &cell.DefaultLifecycle{}
	_, err = newEgressGatewayManager(Params{
		Logger:       logger,
		Lifecycle:    lifecycle,
		Config:       Config{EgressGatewayReconciliationTriggerInterval: time.Millisecond},
		DaemonConfig: &option.DaemonConfig{},
		Policies:     policies,
		Nodes:        nodes,
		Endpoints:    endpoints,
		DB:           db,
		GatewayTable: gatewayTable,
	})
	require.NoError(t, err)

	require.NoError(t, lifecycle.Start(logger, context.Background()))
	t.Cleanup(func() {
		require.NoError(t, lifecycle.Stop(logger, context.Background()))
	})

	policies.process(t, resource.Event[*Policy]{
		Kind: resource.Upsert,
		Object: &v2.CiliumEgressGatewayPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy1"},
			Spec: v2.CiliumEgressGatewayPolicySpec{
				Selectors: []v2.EgressRule{{
					PodSelector: &slimv1.LabelSelector{
						MatchLabels: map[string]string{"app": "test"},
					},
				}},
				DestinationCIDRs: []iputil.Prefix{iputil.PrefixFrom(netip.MustParsePrefix("0.0.0.0/0"))},
				EgressGateway: &v2.EgressGateway{
					NodeSelector: &slimv1.LabelSelector{
						MatchLabels: map[string]string{"egress-gateway": "true"},
					},
					EgressIP: "192.0.2.10",
				},
			},
		},
	})
	policies.sync(t)
	nodes.sync(t)

	// The policies are not applied before all the resources they depend on
	// are known.
	initialized, watch := gatewayTable.Initialized(db.ReadTxn())
	require.False(t, initialized)
	select {
	case <-watch:
		t.Fatal("egress gateways table initialized before the first reconciliation")
	case <-time.After(100 * time.Millisecond):
	}

	endpoints.sync(t)

	select {
	case <-watch:
	case <-time.After(5 * time.Second):
		t.Fatal("egress gateways table not initialized by the first reconciliation")
	}

	// The gateways are part of the transaction which initializes the table.
	txn := db.ReadTxn()
	initialized, _ = gatewayTable.Initialized(txn)
	require.True(t, initialized)
	gw, _, found := gatewayTable.Get(txn, egwTables.GatewayByKey(egwTables.GatewayKey{PolicyName: "policy1"}))
	require.True(t, found)
	require.Equal(t, netip.MustParseAddr("192.0.2.10"), gw.EgressIP)
	require.Equal(t, egwTables.GatewayRoleNone, gw.Role)
}
