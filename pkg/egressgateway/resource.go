// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"github.com/cilium/hive/cell"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"

	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/k8s/utils"
	"github.com/cilium/cilium/pkg/option"
)

type Policy = v2.CiliumEgressGatewayPolicy

func newPolicyResource(lc cell.Lifecycle, c client.Clientset, mp workqueue.MetricsProvider) resource.Resource[*Policy] {
	if !c.IsEnabled() {
		return nil
	}
	lw := utils.ListerWatcherFromTyped(c.CiliumV2().CiliumEgressGatewayPolicies())
	return resource.New[*Policy](lc, lw, mp)
}

// newLeaseResource provides the leases used to elect the active node of the
// highly available egress gateways.
func newLeaseResource(lc cell.Lifecycle, c client.Clientset, mp workqueue.MetricsProvider, dcfg *option.DaemonConfig, cfg HAConfig) resource.Resource[*coordinationv1.Lease] {
	if !c.IsEnabled() || !dcfg.EnableEgressGateway || !cfg.EnableEgressGatewayHA {
		return nil
	}

	lw := utils.ListerWatcherWithModifier(
		utils.ListerWatcherFromTyped(c.CoordinationV1().Leases(dcfg.K8sNamespace)),
		func(opts *metav1.ListOptions) {
			opts.LabelSelector = haLeaseLabel + "=true"
		},
	)
	return resource.New[*coordinationv1.Lease](lc, lw, mp)
}
