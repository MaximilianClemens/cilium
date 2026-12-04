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
	"k8s.io/apimachinery/pkg/util/sets"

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

// errEgressGatewaysNotInitialized is returned for as long as the gateways of
// the local node are not known.
var errEgressGatewaysNotInitialized = errors.New("egress gateways are not initialized yet")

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
// active gateway of.
type egressGatewayPolicy struct {
	// labels are the labels of the policy the selectors of the
	// advertisements are matched against.
	labels labels.Set

	// prefixes are the egress IPs the local node is active for, indexed by
	// the key of their path.
	prefixes map[string]netip.Prefix
}

// egressGatewayAdvert is an advertisement of the EgressGateway type which is
// configured for an address family of a peer.
type egressGatewayAdvert struct {
	peer     PeerID
	family   types.Family
	selector labels.Selector
	advert   v2.BGPAdvertisement
}

func NewEgressGatewayReconciler(in EgressGatewayReconcilerIn) EgressGatewayReconcilerOut {
	if !in.BGPConfig.BGPControlPlaneEnabled() || in.GatewayTable == nil {
		return EgressGatewayReconcilerOut{}
	}

	logger := in.Logger.With(types.ReconcilerLogField, EgressGatewayReconcilerName)

	in.JobGroup.Add(
		// The egress IPs have to be advertised and withdrawn as soon as the
		// active gateway of a policy changes.
		job.Observer("egress-gateway-change-tracker",
			func(ctx context.Context, _ statedb.Change[*egwTables.Gateway]) error {
				in.Signaler.Event(struct{}{})
				return nil
			},
			statedb.Observable(in.DB, in.GatewayTable)),

		// The reconciliation does not proceed before the gateways of the
		// local node are known, see Reconcile.
		job.OneShot("egress-gateway-initialized",
			func(ctx context.Context, _ cell.Health) error {
				initialized, watch := in.GatewayTable.Initialized(in.DB.ReadTxn())
				if initialized {
					return nil
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-watch:
				}
				in.Signaler.Event(struct{}{})
				return nil
			}),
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

	txn := r.db.ReadTxn()
	policies := r.localPolicies(txn)

	// The egress IPs the local node does not serve anymore are withdrawn
	// first, and whatever the state of the advertisements is: another node
	// is advertising them by now, and the traffic the local node attracts is
	// dropped.
	err := r.withdrawPaths(ctx, p, policies)

	desiredPeerAdverts, advertsErr := r.peerAdvert.GetConfiguredAdvertisements(p.DesiredConfig, v2.BGPEgressGatewayAdvert)
	if advertsErr != nil {
		return errors.Join(err, advertsErr)
	}

	adverts, advertsErr := r.parseAdvertisements(desiredPeerAdverts)
	err = errors.Join(err, advertsErr)

	if len(adverts) > 0 {
		if initialized, _ := r.gatewayTable.Initialized(txn); !initialized {
			// The peers are not configured before the egress IPs to
			// advertise are known. A peer of an agent which has been
			// restarted would otherwise be told that the node has finished
			// advertising its routes, and drop the egress IPs it has kept
			// in the meantime.
			return errors.Join(err, errEgressGatewaysNotInitialized, ErrAbortReconcile)
		}
	}

	if rpErr := r.reconcileRoutePolicies(p, adverts, policies); rpErr != nil {
		return errors.Join(err, rpErr)
	}

	return errors.Join(err, r.reconcilePaths(ctx, p, adverts, policies))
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
			policy = &egressGatewayPolicy{
				labels:   egressGatewayPolicyLabelSet(key, gw.PolicyLabels),
				prefixes: make(map[string]netip.Prefix),
			}
			policies[key] = policy
		}

		prefix := netip.PrefixFrom(gw.EgressIP, gw.EgressIP.BitLen())
		policy.prefixes[egressGatewayPathKey(prefix)] = prefix
	}

	return policies
}

// withdrawPaths withdraws the egress IPs the local node is not an active
// gateway for anymore.
func (r *EgressGatewayReconciler) withdrawPaths(ctx context.Context, p ReconcileParams, policies map[resource.Key]*egressGatewayPolicy) error {
	metadata := r.getMetadata(p.BGPInstance)

	desiredPolicyAFPaths := make(ResourceAFPathsMap)
	for key, afPaths := range metadata.PolicyAFPaths {
		policy := policies[key]

		// The paths of the policy which remain advertised.
		keptAFPaths := make(AFPathsMap)
		withdraw := false
		for family, paths := range afPaths {
			for pathKey, path := range paths {
				if policy == nil {
					withdraw = true
				} else if _, served := policy.prefixes[pathKey]; !served {
					withdraw = true
				} else {
					addPathToAFPathsMap(keptAFPaths, family, path)
				}
			}
		}
		if withdraw {
			desiredPolicyAFPaths[key] = keptAFPaths
		}
	}
	if len(desiredPolicyAFPaths) == 0 {
		return nil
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

// parseAdvertisements returns the advertisements of the EgressGateway type of
// all the peers and address families.
//
// An advertisement with an invalid selector is left out and reported: it must
// not keep the egress IPs selected by the other advertisements from being
// advertised.
func (r *EgressGatewayReconciler) parseAdvertisements(desiredPeerAdverts PeerAdvertisements) ([]egressGatewayAdvert, error) {
	var adverts []egressGatewayAdvert

	// The same advertisement usually is configured for several peers.
	selectorErrs := sets.New[string]()

	for peer, peerFamilyAdverts := range desiredPeerAdverts {
		for family, familyAdverts := range peerFamilyAdverts {
			agentFamily := types.ToAgentFamily(family)

			for _, advert := range familyAdverts {
				// sanity check advertisement type
				if advert.AdvertisementType != v2.BGPEgressGatewayAdvert {
					r.logger.Error(
						"BUG: unexpected advertisement type",
						types.AdvertTypeLogField, advert.AdvertisementType,
					)
					continue
				}

				selector, err := slim_metav1.LabelSelectorAsSelector(advert.Selector)
				if err != nil {
					selectorErrs.Insert(err.Error())
					continue
				}

				adverts = append(adverts, egressGatewayAdvert{
					peer:     peer,
					family:   agentFamily,
					selector: selector,
					advert:   advert,
				})
			}
		}
	}

	var err error
	for _, selectorErr := range sets.List(selectorErrs) {
		err = errors.Join(err, fmt.Errorf("failed to convert label selector: %s", selectorErr))
	}
	return adverts, err
}

// advertisedPrefixes returns the egress IPs of the policy to be advertised
// for the given advertisement.
func (a *egressGatewayAdvert) advertisedPrefixes(policy *egressGatewayPolicy) []netip.Prefix {
	// check if the policy matches the selector of the advertisement
	if !a.selector.Matches(policy.labels) {
		return nil
	}

	var prefixes []netip.Prefix
	for _, prefix := range policy.prefixes {
		// we only advertise the egress IPs of the family of the advertisement.
		if a.family.Afi == types.AfiIPv4 && prefix.Addr().Is4() ||
			a.family.Afi == types.AfiIPv6 && prefix.Addr().Is6() {
			prefixes = append(prefixes, prefix)
		}
	}

	return prefixes
}

func (r *EgressGatewayReconciler) reconcilePaths(ctx context.Context, p ReconcileParams, adverts []egressGatewayAdvert, policies map[resource.Key]*egressGatewayPolicy) error {
	metadata := r.getMetadata(p.BGPInstance)

	// The policies the local node is not an active gateway of anymore have
	// been taken care of by withdrawPaths.
	desiredPolicyAFPaths := make(ResourceAFPathsMap)
	for key, policy := range policies {
		desiredAFPaths, err := getDesiredEgressGatewayAFPaths(policy, adverts)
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

func getDesiredEgressGatewayAFPaths(policy *egressGatewayPolicy, adverts []egressGatewayAdvert) (AFPathsMap, error) {
	// Calculate desired paths per address family, collapsing per-peer advertisements into per-family advertisements.
	desiredFamilyAdverts := make(AFPathsMap)

	for _, advert := range adverts {
		for _, prefix := range advert.advertisedPrefixes(policy) {
			path, err := types.NewPathForPrefix(prefix)
			if err != nil {
				return nil, fmt.Errorf("failed to create path for prefix %s: %w", prefix, err)
			}
			path.Family = advert.family
			addPathToAFPathsMap(desiredFamilyAdverts, advert.family, path)
		}
	}

	return desiredFamilyAdverts, nil
}

func (r *EgressGatewayReconciler) reconcileRoutePolicies(p ReconcileParams, adverts []egressGatewayAdvert, policies map[resource.Key]*egressGatewayPolicy) error {
	desiredPolicyStatements := make(ResourceDesiredRoutePolicyMap)

	// mark the statements of the policies the local node is not an active
	// gateway of anymore for removal
	for existing := range r.desiredRoutePolicyTable.List(r.db.ReadTxn(), bgpTables.DesiredRoutePoliciesByInstanceOwner(p.BGPInstance.Name, r.Name())) {
		if _, exists := policies[existing.Resource]; !exists {
			desiredPolicyStatements[existing.Resource] = nil
		}
	}

	for key, policy := range policies {
		desiredStatements, err := r.getDesiredRoutePolicyStatements(p.BGPInstance.Name, key, policy, adverts)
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

func (r *EgressGatewayReconciler) getDesiredRoutePolicyStatements(instanceName string, key resource.Key, policy *egressGatewayPolicy, adverts []egressGatewayAdvert) ([]*bgpTables.DesiredRoutePolicy, error) {
	desiredStatements := make(map[bgpTables.DesiredRoutePolicyKey]*bgpTables.DesiredRoutePolicy)

	for _, advert := range adverts {
		if advert.peer.Address == "" {
			continue
		}
		peerAddr, err := netip.ParseAddr(advert.peer.Address)
		if err != nil {
			return nil, fmt.Errorf("failed to parse peer address: %w", err)
		}

		var v4Prefixes, v6Prefixes types.PolicyPrefixList
		for _, prefix := range advert.advertisedPrefixes(policy) {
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

		name := PolicyStatementName(advert.advert.AdvertisementType, key.Name)
		statements, err := CreatePolicyStatements(name, peerAddr, v4Prefixes, v6Prefixes, advert.advert)
		if err != nil {
			return nil, err
		}
		for _, statement := range statements {
			desired := &bgpTables.DesiredRoutePolicy{
				Instance:   instanceName,
				Peer:       advert.peer.Name,
				PolicyType: types.RoutePolicyTypeExport,
				Priority:   r.Priority(),
				Owner:      r.Name(),
				Resource:   key,
				Statement:  statement,
			}

			existing, exists := desiredStatements[desired.GetKey()]
			if !exists {
				desiredStatements[desired.GetKey()] = desired
				continue
			}

			// The policy is selected by multiple advertisements of the
			// peer: a peer only has a single statement for the egress IPs
			// of a policy, which combines their attributes.
			merged, err := mergeRoutePolicyStatements(existing.Statement, statement)
			if err != nil {
				return nil, fmt.Errorf("failed to merge route policy statement %q of egress gateway policy %q: %w", statement.Name, key.Name, err)
			}
			existing.Statement = merged
		}
	}

	return slices.Collect(maps.Values(desiredStatements)), nil
}

// egressGatewayPathKey returns the key of the path of an egress IP in a
// PathMap.
func egressGatewayPathKey(prefix netip.Prefix) string {
	return prefix.String()
}

func egressGatewayPolicyLabelSet(key resource.Key, policyLabels map[string]string) labels.Set {
	labelSet := maps.Clone(policyLabels)
	if labelSet == nil {
		labelSet = make(map[string]string)
	}
	labelSet[egressGatewayPolicyNameLabel] = key.Name
	return labels.Set(labelSet)
}

func (r *EgressGatewayReconciler) getMetadata(i *instance.BGPInstance) EgressGatewayReconcilerMetadata {
	return r.metadata[i.Name]
}

func (r *EgressGatewayReconciler) setMetadata(i *instance.BGPInstance, metadata EgressGatewayReconcilerMetadata) {
	r.metadata[i.Name] = metadata
}
