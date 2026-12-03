// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/bgp/agent/signaler"
	"github.com/cilium/cilium/pkg/bgp/config"
	"github.com/cilium/cilium/pkg/bgp/manager/instance"
	bgpTables "github.com/cilium/cilium/pkg/bgp/manager/tables"
	"github.com/cilium/cilium/pkg/bgp/types"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/labels"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// egressGatewayPolicyNameLabel is a label that is implicitly set on all
// CiliumEgressGatewayPolicies when matching them against the selector of an
// advertisement. It allows selecting a policy by its name.
const egressGatewayPolicyNameLabel = "io.cilium.egressgatewaypolicy.name"

type EgressGatewayReconcilerOut struct {
	cell.Out

	Reconciler ConfigReconciler `group:"bgp-config-reconciler"`
}

type EgressGatewayReconcilerIn struct {
	cell.In

	Logger     *slog.Logger
	BGPConfig  config.BGPConfig
	PeerAdvert *CiliumPeerAdvertisement
	JobGroup   job.Group
	Signaler   *signaler.BGPCPSignaler

	DB                      *statedb.DB
	GatewayTable            statedb.Table[*egwTables.Gateway] `optional:"true"`
	DesiredRoutePolicyTable statedb.RWTable[*bgpTables.DesiredRoutePolicy]
}

// EgressGatewayReconciler advertises the egress IPs of the
// CiliumEgressGatewayPolicies selected by advertisements of the EgressGateway
// type, for as long as the local node is the active gateway of the policy and
// ready to forward its traffic.
type EgressGatewayReconciler struct {
	logger                  *slog.Logger
	peerAdvert              *CiliumPeerAdvertisement
	db                      *statedb.DB
	gatewayTable            statedb.Table[*egwTables.Gateway]
	desiredRoutePolicyTable statedb.RWTable[*bgpTables.DesiredRoutePolicy]
	metadata                map[string]EgressGatewayReconcilerMetadata
}

// EgressGatewayReconcilerMetadata holds the advertised egress IPs, keyed by
// the name of the CiliumEgressGatewayPolicy they belong to.
type EgressGatewayReconcilerMetadata struct {
	PolicyAFPaths ResourceAFPathsMap
}

// egressGatewayPolicy is a CiliumEgressGatewayPolicy the local node is an
// active gateway of, together with the egress IPs it is active for.
type egressGatewayPolicy struct {
	labels    map[string]string
	egressIPs []netip.Addr
}

func NewEgressGatewayReconciler(in EgressGatewayReconcilerIn) EgressGatewayReconcilerOut {
	if !in.BGPConfig.BGPControlPlaneEnabled() || in.GatewayTable == nil {
		return EgressGatewayReconcilerOut{}
	}

	logger := in.Logger.With(types.ReconcilerLogField, EgressGatewayReconcilerName)

	// The egress IPs have to be advertised and withdrawn as soon as the
	// active gateway of a policy changes.
	in.JobGroup.Add(
		job.Observer("egress-gateway-change-tracker",
			func(ctx context.Context, _ statedb.Change[*egwTables.Gateway]) error {
				in.Signaler.Event(struct{}{})
				return nil
			},
			statedb.Observable(in.DB, in.GatewayTable)),
	)

	return EgressGatewayReconcilerOut{
		Reconciler: &EgressGatewayReconciler{
			logger:                  logger,
			peerAdvert:              in.PeerAdvert,
			db:                      in.DB,
			gatewayTable:            in.GatewayTable,
			desiredRoutePolicyTable: in.DesiredRoutePolicyTable,
			metadata:                make(map[string]EgressGatewayReconcilerMetadata),
		},
	}
}

func (r *EgressGatewayReconciler) Name() string {
	return EgressGatewayReconcilerName
}

func (r *EgressGatewayReconciler) Priority() int {
	return EgressGatewayReconcilerPriority
}

func (r *EgressGatewayReconciler) Init(i *instance.BGPInstance) error {
	if i == nil {
		return fmt.Errorf("BUG: %s reconciler initialization with nil BGPInstance", r.Name())
	}
	r.metadata[i.Name] = EgressGatewayReconcilerMetadata{
		PolicyAFPaths: make(ResourceAFPathsMap),
	}
	return nil
}

func (r *EgressGatewayReconciler) Cleanup(i *instance.BGPInstance) {
	if i != nil {
		if err := cleanupDesiredRoutePolicyStatements(r.db, r.desiredRoutePolicyTable, i.Name, r.Name()); err != nil {
			r.logger.Warn("Failed to clean up desired route policies",
				logfields.Error, err,
				types.InstanceLogField, i.Name,
				logfields.Owner, r.Name(),
			)
		}
		delete(r.metadata, i.Name)
	}
}

func (r *EgressGatewayReconciler) Reconcile(ctx context.Context, p ReconcileParams) error {
	if err := p.ValidateParams(); err != nil {
		return err
	}

	desiredPeerAdverts, err := r.peerAdvert.GetConfiguredAdvertisements(p.DesiredConfig, v2.BGPEgressGatewayAdvert)
	if err != nil {
		return err
	}

	policies := r.localPolicies(r.db.ReadTxn())

	if err := r.reconcileRoutePolicies(p, desiredPeerAdverts, policies); err != nil {
		return err
	}

	return r.reconcilePaths(ctx, p, desiredPeerAdverts, policies)
}

// localPolicies returns the policies the local node is an active gateway of,
// together with the egress IPs it is active for.
func (r *EgressGatewayReconciler) localPolicies(txn statedb.ReadTxn) map[resource.Key]*egressGatewayPolicy {
	policies := make(map[resource.Key]*egressGatewayPolicy)

	for gw := range r.gatewayTable.All(txn) {
		// An egress IP which is not ready to be used is not advertised, as
		// the traffic it attracts would be dropped.
		if !gw.IsServing() || !gw.EgressIP.IsValid() {
			continue
		}

		key := resource.Key{Name: gw.PolicyName}
		policy, exists := policies[key]
		if !exists {
			policy = &egressGatewayPolicy{labels: gw.PolicyLabels}
			policies[key] = policy
		}
		if !slices.Contains(policy.egressIPs, gw.EgressIP) {
			policy.egressIPs = append(policy.egressIPs, gw.EgressIP)
		}
	}

	return policies
}

func (r *EgressGatewayReconciler) reconcilePaths(ctx context.Context, p ReconcileParams, desiredPeerAdverts PeerAdvertisements, policies map[resource.Key]*egressGatewayPolicy) error {
	metadata := r.getMetadata(p.BGPInstance)

	desiredPolicyAFPaths := make(ResourceAFPathsMap)

	// Withdraw the egress IPs of the policies the local node is not an
	// active gateway of anymore.
	for key := range metadata.PolicyAFPaths {
		if _, exists := policies[key]; !exists {
			desiredPolicyAFPaths[key] = nil
		}
	}

	for key, policy := range policies {
		desiredAFPaths, err := r.getDesiredAFPaths(key, policy, desiredPeerAdverts)
		if err != nil {
			return err
		}
		desiredPolicyAFPaths[key] = desiredAFPaths
	}

	var err error
	metadata.PolicyAFPaths, err = ReconcileResourceAFPaths(ReconcileResourceAFPathsParams{
		Logger:                 r.logger.With(types.InstanceLogField, p.DesiredConfig.Name),
		Ctx:                    ctx,
		Router:                 p.BGPInstance.Router,
		DesiredResourceAFPaths: desiredPolicyAFPaths,
		CurrentResourceAFPaths: metadata.PolicyAFPaths,
	})

	r.setMetadata(p.BGPInstance, metadata)
	return err
}

func (r *EgressGatewayReconciler) getDesiredAFPaths(key resource.Key, policy *egressGatewayPolicy, desiredPeerAdverts PeerAdvertisements) (AFPathsMap, error) {
	// Calculate desired paths per address family, collapsing per-peer advertisements into per-family advertisements.
	desiredFamilyAdverts := make(AFPathsMap)

	for _, peerFamilyAdverts := range desiredPeerAdverts {
		for family, familyAdverts := range peerFamilyAdverts {
			agentFamily := types.ToAgentFamily(family)

			for _, advert := range familyAdverts {
				prefixes, err := r.getAdvertisedPrefixes(key, policy, agentFamily, advert)
				if err != nil {
					return nil, err
				}

				for _, prefix := range prefixes {
					path, err := types.NewPathForPrefix(prefix)
					if err != nil {
						return nil, fmt.Errorf("failed to create path for prefix %s: %w", prefix, err)
					}
					path.Family = agentFamily
					addPathToAFPathsMap(desiredFamilyAdverts, agentFamily, path)
				}
			}
		}
	}

	return desiredFamilyAdverts, nil
}

// getAdvertisedPrefixes returns the egress IPs of the policy to be advertised
// for the given address family by the given advertisement.
func (r *EgressGatewayReconciler) getAdvertisedPrefixes(key resource.Key, policy *egressGatewayPolicy, family types.Family, advert v2.BGPAdvertisement) ([]netip.Prefix, error) {
	// sanity check advertisement type
	if advert.AdvertisementType != v2.BGPEgressGatewayAdvert {
		r.logger.Error(
			"BUG: unexpected advertisement type",
			types.AdvertTypeLogField, advert.AdvertisementType,
		)
		return nil, nil
	}

	// check if the policy matches the selector of the advertisement
	policySelector, err := slim_metav1.LabelSelectorAsSelector(advert.Selector)
	if err != nil {
		return nil, fmt.Errorf("failed to convert label selector: %w", err)
	}
	if !policySelector.Matches(egressGatewayPolicyLabelSet(key, policy)) {
		return nil, nil
	}

	var prefixes []netip.Prefix
	for _, egressIP := range policy.egressIPs {
		// we only advertise the egress IPs of the family of the advertisement.
		if family.Afi == types.AfiIPv4 && egressIP.Is4() ||
			family.Afi == types.AfiIPv6 && egressIP.Is6() {
			prefixes = append(prefixes, netip.PrefixFrom(egressIP, egressIP.BitLen()))
		}
	}

	return prefixes, nil
}

func (r *EgressGatewayReconciler) reconcileRoutePolicies(p ReconcileParams, desiredPeerAdverts PeerAdvertisements, policies map[resource.Key]*egressGatewayPolicy) error {
	desiredPolicyStatements := make(ResourceDesiredRoutePolicyMap)

	// mark the statements of the policies the local node is not an active
	// gateway of anymore for removal
	for existing := range r.desiredRoutePolicyTable.List(r.db.ReadTxn(), bgpTables.DesiredRoutePoliciesByInstanceOwner(p.BGPInstance.Name, r.Name())) {
		if _, exists := policies[existing.Resource]; !exists {
			desiredPolicyStatements[existing.Resource] = nil
		}
	}

	for key, policy := range policies {
		desiredStatements, err := r.getDesiredRoutePolicyStatements(p.BGPInstance.Name, key, policy, desiredPeerAdverts)
		if err != nil {
			return err
		}
		desiredPolicyStatements[key] = desiredStatements
	}

	tx := r.db.WriteTxn(r.desiredRoutePolicyTable)
	defer tx.Abort()

	var err error
	for key, desiredStatements := range desiredPolicyStatements {
		err = errors.Join(err, reconcileDesiredRoutePolicyStatements(tx, r.desiredRoutePolicyTable, p.BGPInstance.Name, r.Name(), key, desiredStatements))
	}
	if err != nil {
		return err
	}
	tx.Commit()
	return nil
}

func (r *EgressGatewayReconciler) getDesiredRoutePolicyStatements(instanceName string, key resource.Key, policy *egressGatewayPolicy, desiredPeerAdverts PeerAdvertisements) ([]*bgpTables.DesiredRoutePolicy, error) {
	desiredStatements := []*bgpTables.DesiredRoutePolicy{}

	for peer, peerFamilyAdverts := range desiredPeerAdverts {
		if peer.Address == "" {
			continue
		}
		peerAddr, err := netip.ParseAddr(peer.Address)
		if err != nil {
			return nil, fmt.Errorf("failed to parse peer address: %w", err)
		}

		for family, familyAdverts := range peerFamilyAdverts {
			agentFamily := types.ToAgentFamily(family)

			for _, advert := range familyAdverts {
				prefixes, err := r.getAdvertisedPrefixes(key, policy, agentFamily, advert)
				if err != nil {
					return nil, err
				}

				var v4Prefixes, v6Prefixes types.PolicyPrefixList
				for _, prefix := range prefixes {
					rpPrefix := types.RoutePolicyPrefix{CIDR: prefix, PrefixLenMin: prefix.Bits(), PrefixLenMax: prefix.Bits()}
					if prefix.Addr().Is4() {
						v4Prefixes = append(v4Prefixes, rpPrefix)
					} else {
						v6Prefixes = append(v6Prefixes, rpPrefix)
					}
				}
				if len(v4Prefixes) == 0 && len(v6Prefixes) == 0 {
					continue
				}

				name := PolicyStatementName(advert.AdvertisementType, key.Name)
				statements, err := CreatePolicyStatements(name, peerAddr, v4Prefixes, v6Prefixes, advert)
				if err != nil {
					return nil, err
				}
				for _, statement := range statements {
					desiredStatements = append(desiredStatements, &bgpTables.DesiredRoutePolicy{
						Instance:   instanceName,
						Peer:       peer.Name,
						PolicyType: types.RoutePolicyTypeExport,
						Priority:   r.Priority(),
						Owner:      r.Name(),
						Resource:   key,
						Statement:  statement,
					})
				}
			}
		}
	}

	return desiredStatements, nil
}

func egressGatewayPolicyLabelSet(key resource.Key, policy *egressGatewayPolicy) labels.Labels {
	policyLabels := maps.Clone(policy.labels)
	if policyLabels == nil {
		policyLabels = make(map[string]string)
	}
	policyLabels[egressGatewayPolicyNameLabel] = key.Name
	return labels.Set(policyLabels)
}

func (r *EgressGatewayReconciler) getMetadata(i *instance.BGPInstance) EgressGatewayReconcilerMetadata {
	return r.metadata[i.Name]
}

func (r *EgressGatewayReconciler) setMetadata(i *instance.BGPInstance, metadata EgressGatewayReconcilerMetadata) {
	r.metadata[i.Name] = metadata
}
