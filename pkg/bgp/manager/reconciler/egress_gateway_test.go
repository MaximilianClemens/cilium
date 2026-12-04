// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package reconciler

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/bgp/agent/signaler"
	"github.com/cilium/cilium/pkg/bgp/config"
	"github.com/cilium/cilium/pkg/bgp/manager/instance"
	"github.com/cilium/cilium/pkg/bgp/manager/store"
	bgpTables "github.com/cilium/cilium/pkg/bgp/manager/tables"
	"github.com/cilium/cilium/pkg/bgp/types"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	ciliumhive "github.com/cilium/cilium/pkg/hive"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/time"
)

var (
	redEgressPolicyName    = "red-egress"
	redEgressPolicyKey     = resource.Key{Name: redEgressPolicyName}
	redEgressPolicyLabels  = map[string]string{"egress": "red"}
	redEgressLabelSelector = slimv1.LabelSelector{MatchLabels: redEgressPolicyLabels}
	redEgressNameSelector  = slimv1.LabelSelector{MatchLabels: map[string]string{
		egressGatewayPolicyNameLabel: redEgressPolicyName,
	}}
	redEgressIPv4  = netip.MustParseAddr("192.0.2.10")
	redEgressIP2v4 = netip.MustParseAddr("192.0.2.11")
	redEgressIPv6  = netip.MustParseAddr("2001:db8::10")

	blueEgressPolicyName    = "blue-egress"
	blueEgressPolicyKey     = resource.Key{Name: blueEgressPolicyName}
	blueEgressPolicyLabels  = map[string]string{"egress": "blue"}
	blueEgressLabelSelector = slimv1.LabelSelector{MatchLabels: blueEgressPolicyLabels}
	blueEgressIPv4          = netip.MustParseAddr("198.51.100.10")

	redEgressGatewayAdvert = func(selector *slimv1.LabelSelector) *v2.CiliumBGPAdvertisement {
		return &v2.CiliumBGPAdvertisement{
			ObjectMeta: metav1.ObjectMeta{
				Name: "red-egress-gateway-advertisement",
				Labels: map[string]string{
					"advertise": "red_bgp",
				},
			},
			Spec: v2.CiliumBGPAdvertisementSpec{
				Advertisements: []v2.BGPAdvertisement{
					{
						AdvertisementType: v2.BGPEgressGatewayAdvert,
						Selector:          selector,
						Attributes: &v2.BGPAttributes{
							Communities: &v2.BGPCommunities{
								Standard: []v2.BGPStandardCommunity{
									"65000:400",
								},
							},
						},
					},
				},
			},
		}
	}

	blueEgressGatewayAdvert = func(selector *slimv1.LabelSelector) *v2.CiliumBGPAdvertisement {
		return &v2.CiliumBGPAdvertisement{
			ObjectMeta: metav1.ObjectMeta{
				Name: "blue-egress-gateway-advertisement",
				Labels: map[string]string{
					"advertise": "blue_bgp",
				},
			},
			Spec: v2.CiliumBGPAdvertisementSpec{
				Advertisements: []v2.BGPAdvertisement{
					{
						AdvertisementType: v2.BGPEgressGatewayAdvert,
						Selector:          selector,
						Attributes: &v2.BGPAttributes{
							Communities: &v2.BGPCommunities{
								Standard: []v2.BGPStandardCommunity{
									"65355:400",
								},
							},
						},
					},
				},
			},
		}
	}

	// redPeerV465001 is the red peer, with a peer configuration which only
	// enables the IPv4 address family.
	redPeerV465001 = v2.CiliumBGPNodePeer{
		Name:        "red-peer-65001",
		PeerAddress: ptr.To[string]("10.10.10.1"),
		PeerConfigRef: &v2.PeerConfigReference{
			Name: "peer-config-red-v4",
		},
	}
)

// egressGatewayRow returns a row of the egress gateways table for an
// operational gateway of the given policy.
func egressGatewayRow(policy string, index int, labels map[string]string, egressIP netip.Addr, mode v2.EgressGatewayHAMode, role egwTables.GatewayRole) *egwTables.Gateway {
	return &egwTables.Gateway{
		PolicyName:   policy,
		Index:        index,
		PolicyLabels: labels,
		EgressIP:     egressIP,
		Mode:         string(mode),
		Role:         role,
	}
}

// egressGatewayRoutePolicy returns the route policy expected for the given
// peer, policy and egress IPs. All the egress IPs must be of the same address
// family.
func egressGatewayRoutePolicy(peer v2.CiliumBGPNodePeer, policy string, community string, egressIPs ...netip.Addr) *bgpTables.DesiredRoutePolicy {
	family := "ipv4"
	if egressIPs[0].Is6() {
		family = "ipv6"
	}

	prefixes := make([]types.RoutePolicyPrefix, 0, len(egressIPs))
	for _, egressIP := range egressIPs {
		prefixes = append(prefixes, types.RoutePolicyPrefix{
			CIDR:         netip.PrefixFrom(egressIP, egressIP.BitLen()),
			PrefixLenMin: egressIP.BitLen(),
			PrefixLenMax: egressIP.BitLen(),
		})
	}

	return &bgpTables.DesiredRoutePolicy{
		Instance:   "fake-instance",
		Peer:       peer.Name,
		PolicyType: types.RoutePolicyTypeExport,
		Priority:   EgressGatewayReconcilerPriority,
		Owner:      EgressGatewayReconcilerName,
		Resource:   resource.Key{Name: policy},
		Statement: &types.RoutePolicyStatement{
			Name: PolicyStatementName(v2.BGPEgressGatewayAdvert, policy) + "-" + family,
			Conditions: types.RoutePolicyConditions{
				MatchNeighbors: &types.RoutePolicyNeighborMatch{
					Type:      types.RoutePolicyMatchAny,
					Neighbors: []netip.Addr{netip.MustParseAddr(*peer.PeerAddress)},
				},
				MatchPrefixes: &types.RoutePolicyPrefixMatch{
					Type:     types.RoutePolicyMatchAny,
					Prefixes: prefixes,
				},
			},
			Actions: types.RoutePolicyActions{
				RouteAction:    types.RoutePolicyActionAccept,
				AddCommunities: []string{community},
			},
		},
	}
}

type egressGatewayTestFixture struct {
	hive        *ciliumhive.Hive
	db          *statedb.DB
	gateways    statedb.RWTable[*egwTables.Gateway]
	peerConfigs *store.MockBGPCPResourceStore[*v2.CiliumBGPPeerConfig]
	signaler    *signaler.BGPCPSignaler
	reconciler  *EgressGatewayReconciler

	// uninitialized is true if the egress gateways table has to be
	// initialized by the test, using gatewaysInitialized.
	uninitialized       bool
	gatewaysInitialized func(statedb.WriteTxn)
}

// withUninitializedGateways leaves the egress gateways table uninitialized.
func withUninitializedGateways(f *egressGatewayTestFixture) {
	f.uninitialized = true
}

func newEgressGatewayTestFixture(t *testing.T, peerConfigs []*v2.CiliumBGPPeerConfig, adverts []*v2.CiliumBGPAdvertisement, opts ...func(*egressGatewayTestFixture)) *egressGatewayTestFixture {
	f := &egressGatewayTestFixture{
		peerConfigs: store.NewMockBGPCPResourceStore[*v2.CiliumBGPPeerConfig](),
	}
	for _, opt := range opts {
		opt(f)
	}
	for _, peerConfig := range peerConfigs {
		f.peerConfigs.Upsert(peerConfig)
	}

	f.hive = ciliumhive.New(
		cell.Module("egress-gateway-reconciler-test", "Egress gateway reconciler test",
			cell.Provide(
				signaler.NewBGPCPSignaler,

				egwTables.NewGatewayTable,
				statedb.RWTable[*egwTables.Gateway].ToTable,
				bgpTables.NewDesiredRoutePoliciesTable,

				func() *CiliumPeerAdvertisement {
					return NewCiliumPeerAdvertisement(
						PeerAdvertisementIn{
							Logger:          hivetest.Logger(t),
							PeerConfigStore: f.peerConfigs,
							AdvertStore:     store.InitMockStore[*v2.CiliumBGPAdvertisement](adverts),
						})
				},
				func() config.BGPConfig {
					return config.BGPConfig{Enable: true}
				},
			),
			cell.Invoke(func(p EgressGatewayReconcilerIn, gateways statedb.RWTable[*egwTables.Gateway]) {
				f.db = p.DB
				f.gateways = gateways
				f.signaler = p.Signaler
				if f.uninitialized {
					tx := f.db.WriteTxn(f.gateways)
					f.gatewaysInitialized = f.gateways.RegisterInitializer(tx, "test")
					tx.Commit()
				}
				f.reconciler = NewEgressGatewayReconciler(p).Reconciler.(*EgressGatewayReconciler)
			}),
		),
	)

	log := hivetest.Logger(t)
	require.NoError(t, f.hive.Start(log, context.Background()))
	t.Cleanup(func() {
		f.hive.Stop(log, context.Background())
	})

	return f
}

// egressGatewayTestRouter counts the paths which are advertised and withdrawn.
type egressGatewayTestRouter struct {
	types.Router

	changes int
}

func (r *egressGatewayTestRouter) AdvertisePath(ctx context.Context, p types.PathRequest) (types.PathResponse, error) {
	r.changes++
	return r.Router.AdvertisePath(ctx, p)
}

func (r *egressGatewayTestRouter) WithdrawPath(ctx context.Context, p types.PathRequest) error {
	r.changes++
	return r.Router.WithdrawPath(ctx, p)
}

// routes returns the prefixes advertised by the router.
func (r *egressGatewayTestRouter) routes(t *testing.T) []string {
	t.Helper()

	res, err := r.GetRoutes(context.Background(), &types.GetRoutesRequest{})
	require.NoError(t, err)

	var prefixes []string
	for _, route := range res.Routes {
		prefixes = append(prefixes, route.Prefix)
	}
	slices.Sort(prefixes)
	return prefixes
}

func Test_EgressGatewayAdvertisements(t *testing.T) {
	ipv4Unicast := types.Family{Afi: types.AfiIPv4, Safi: types.SafiUnicast}
	ipv6Unicast := types.Family{Afi: types.AfiIPv6, Safi: types.SafiUnicast}

	prefix := func(addr netip.Addr) string {
		return netip.PrefixFrom(addr, addr.BitLen()).String()
	}

	tests := []struct {
		name                       string
		peers                      []v2.CiliumBGPNodePeer
		peerConfig                 []*v2.CiliumBGPPeerConfig
		advertisements             []*v2.CiliumBGPAdvertisement
		gateways                   []*egwTables.Gateway
		preconfiguredPolicyAFPaths map[resource.Key]map[types.Family]map[string]struct{}
		preconfiguredRPs           []*bgpTables.DesiredRoutePolicy
		expectedPolicyAFPaths      map[resource.Key]map[types.Family]map[string]struct{}
		// expectedRoutes are the routes expected in the router. They are
		// derived from expectedPolicyAFPaths if not set.
		expectedRoutes []string
		expectedRPs    []*bgpTables.DesiredRoutePolicy
	}{
		{
			name:       "advertisement selects policies (by label), local node is the active gateway",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001, bluePeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig, bluePeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
				blueEgressGatewayAdvert(&blueEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, blueEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
				blueEgressPolicyKey: {
					ipv4Unicast: {prefix(blueEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
				egressGatewayRoutePolicy(bluePeer65001, blueEgressPolicyName, "65355:400", blueEgressIPv4),
			},
		},
		{
			name:       "advertisement selects policy (by name), local node is the active gateway",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressNameSelector),
			},
			gateways: []*egwTables.Gateway{
				// The policy has no labels.
				egressGatewayRow(redEgressPolicyName, 0, nil, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, blueEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
			},
		},
		{
			name:       "dual stack, multiple gateways of the same policy",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIP2v4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(redEgressPolicyName, 2, redEgressPolicyLabels, redEgressIPv6, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				// The same egress IP is only advertised once.
				egressGatewayRow(redEgressPolicyName, 3, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {
						prefix(redEgressIPv4):  struct{}{},
						prefix(redEgressIP2v4): struct{}{},
					},
					ipv6Unicast: {
						prefix(redEgressIPv6): struct{}{},
					},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4, redEgressIP2v4),
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv6),
			},
		},
		{
			name:       "peer without the address family of the egress IP",
			peers:      []v2.CiliumBGPNodePeer{redPeerV465001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfigV4},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIPv6, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeerV465001, redEgressPolicyName, "65000:400", redEgressIPv4),
			},
		},
		{
			name:       "gateways which are not highly available or use the L2 mode are advertised as well",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, "", egwTables.GatewayRoleActive),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIP2v4, v2.EgressGatewayHAModeL2, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {
						prefix(redEgressIPv4):  struct{}{},
						prefix(redEgressIP2v4): struct{}{},
					},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4, redEgressIP2v4),
			},
		},
		{
			name:       "local node is not the active gateway",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIP2v4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleNone),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "local node is the active gateway, but the egress IP is not ready",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				{
					PolicyName:   redEgressPolicyName,
					PolicyLabels: redEgressPolicyLabels,
					EgressIP:     redEgressIPv4,
					Mode:         string(v2.EgressGatewayHAModeBGP),
					Role:         egwTables.GatewayRoleActive,
					Status:       "egress IP is not assigned",
				},
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "gateway without an egress IP",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, netip.Addr{}, "", egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "advertisement without a selector",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(nil),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "advertisement does not select the policy",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&blueEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "no advertisement of the egress gateway type",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redAdvertWithSelector(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "egress IPs are withdrawn when the local node stops being the active gateway",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIPv6, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
			},
			preconfiguredPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
					ipv6Unicast: {prefix(redEgressIPv6): struct{}{}},
				},
			},
			preconfiguredRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv6),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{},
			expectedRPs:           nil,
		},
		{
			name:       "egress IPs are withdrawn when the policy is removed, the other ones are kept",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&slimv1.LabelSelector{
					MatchExpressions: []slimv1.LabelSelectorRequirement{{
						Key:      "egress",
						Operator: slimv1.LabelSelectorOpExists,
					}},
				}),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, blueEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			preconfiguredPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
				blueEgressPolicyKey: {
					ipv4Unicast: {prefix(blueEgressIPv4): struct{}{}},
				},
			},
			preconfiguredRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
				egressGatewayRoutePolicy(redPeer65001, blueEgressPolicyName, "65000:400", blueEgressIPv4),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				blueEgressPolicyKey: {
					ipv4Unicast: {prefix(blueEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, blueEgressPolicyName, "65000:400", blueEgressIPv4),
			},
		},
		{
			name:       "egress IP of a policy changes",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIP2v4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			preconfiguredPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			preconfiguredRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIP2v4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIP2v4),
			},
		},
		{
			name:       "single egress IP of a policy is withdrawn, the other ones are kept",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(redEgressPolicyName, 1, redEgressPolicyLabels, redEgressIP2v4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
				egressGatewayRow(redEgressPolicyName, 2, redEgressPolicyLabels, redEgressIPv6, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
			},
			preconfiguredPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {
						prefix(redEgressIPv4):  struct{}{},
						prefix(redEgressIP2v4): struct{}{},
					},
					ipv6Unicast: {prefix(redEgressIPv6): struct{}{}},
				},
			},
			preconfiguredRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4, redEgressIP2v4),
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv6),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
			},
		},
		{
			name:       "egress IP shared by two policies stays advertised for as long as one of them is served",
			peers:      []v2.CiliumBGPNodePeer{redPeer65001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfig},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&slimv1.LabelSelector{}),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			preconfiguredPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
				blueEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			preconfiguredRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, redEgressPolicyName, "65000:400", redEgressIPv4),
				egressGatewayRoutePolicy(redPeer65001, blueEgressPolicyName, "65000:400", redEgressIPv4),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				blueEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			expectedRoutes: []string{prefix(redEgressIPv4)},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				egressGatewayRoutePolicy(redPeer65001, blueEgressPolicyName, "65000:400", redEgressIPv4),
			},
		},
		{
			name:       "attributes of multiple advertisements selecting the same policy are merged",
			peers:      []v2.CiliumBGPNodePeer{redPeerV465001},
			peerConfig: []*v2.CiliumBGPPeerConfig{redPeerConfigV4},
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&redEgressLabelSelector),
				func() *v2.CiliumBGPAdvertisement {
					advert := redEgressGatewayAdvert(&redEgressNameSelector)
					advert.Name = "red-egress-gateway-advertisement-by-name"
					advert.Spec.Advertisements[0].Attributes = &v2.BGPAttributes{
						Communities: &v2.BGPCommunities{
							Standard: []v2.BGPStandardCommunity{"65000:500"},
						},
						LocalPreference: ptr.To[int64](200),
					}
					return advert
				}(),
			},
			gateways: []*egwTables.Gateway{
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			},
			expectedPolicyAFPaths: map[resource.Key]map[types.Family]map[string]struct{}{
				redEgressPolicyKey: {
					ipv4Unicast: {prefix(redEgressIPv4): struct{}{}},
				},
			},
			expectedRPs: []*bgpTables.DesiredRoutePolicy{
				func() *bgpTables.DesiredRoutePolicy {
					rp := egressGatewayRoutePolicy(redPeerV465001, redEgressPolicyName, "65000:400", redEgressIPv4)
					rp.Statement.Actions.AddCommunities = []string{"65000:400", "65000:500"}
					rp.Statement.Actions.SetLocalPreference = ptr.To[int64](200)
					return rp
				}(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := require.New(t)

			f := newEgressGatewayTestFixture(t, tt.peerConfig, tt.advertisements)

			testBGPInstance := instance.NewFakeBGPInstance()
			router := &egressGatewayTestRouter{Router: testBGPInstance.Router}
			testBGPInstance.Router = router
			req.NoError(f.reconciler.Init(testBGPInstance))
			t.Cleanup(func() {
				f.reconciler.Cleanup(testBGPInstance)
			})

			reconcileParams := ReconcileParams{
				BGPInstance: testBGPInstance,
				DesiredConfig: &v2.CiliumBGPNodeInstance{
					Name:     "bgp-65001",
					LocalASN: ptr.To[int64](65001),
					Peers:    tt.peers,
				},
				CiliumNode: &v2.CiliumNode{
					ObjectMeta: metav1.ObjectMeta{
						Name: "Test Node",
					},
				},
			}

			// set the preconfigured advertisements
			presetPolicyAFPaths := make(ResourceAFPathsMap)
			for policy, prePolicyAFPaths := range tt.preconfiguredPolicyAFPaths {
				presetPolicyAFPaths[policy] = make(AFPathsMap)
				for fam, afPaths := range prePolicyAFPaths {
					pathSet := make(PathMap)
					for prePath := range afPaths {
						path := types.MustNewPathForPrefix(netip.MustParsePrefix(prePath))
						path.Family = fam
						pathSet[prePath] = path

						_, err := router.AdvertisePath(context.Background(), types.PathRequest{Path: path})
						req.NoError(err)
					}
					presetPolicyAFPaths[policy][fam] = pathSet
				}
			}
			f.reconciler.setMetadata(testBGPInstance, EgressGatewayReconcilerMetadata{
				PolicyAFPaths: presetPolicyAFPaths,
			})

			// set preconfigured policy entries and the egress gateways
			tx := f.db.WriteTxn(f.reconciler.desiredRoutePolicyTable, f.gateways)
			defer tx.Abort()
			for _, policy := range tt.preconfiguredRPs {
				_, _, err := f.reconciler.desiredRoutePolicyTable.Insert(tx, policy)
				req.NoError(err)
			}
			for _, gw := range tt.gateways {
				_, _, err := f.gateways.Insert(tx, gw)
				req.NoError(err)
			}
			tx.Commit()

			// run the reconciler twice to ensure idempotency: the second
			// run must not advertise or withdraw anything
			req.NoError(f.reconciler.Reconcile(context.Background(), reconcileParams))
			router.changes = 0
			req.NoError(f.reconciler.Reconcile(context.Background(), reconcileParams))
			req.Zero(router.changes, "paths changed by a reconciliation without any change")

			// check if the advertisements are as expected
			runningPolicyAFPaths := make(map[resource.Key]map[types.Family]map[string]struct{})
			for policy, policyAFPaths := range f.reconciler.getMetadata(testBGPInstance).PolicyAFPaths {
				runningPolicyAFPaths[policy] = make(map[types.Family]map[string]struct{})
				for fam, afPaths := range policyAFPaths {
					pathSet := make(map[string]struct{})
					for pathKey := range afPaths {
						pathSet[pathKey] = struct{}{}
					}
					runningPolicyAFPaths[policy][fam] = pathSet
				}
			}

			req.Equal(tt.expectedPolicyAFPaths, runningPolicyAFPaths)
			requireDesiredRoutePolicies(t, f.db, f.reconciler.desiredRoutePolicyTable,
				testBGPInstance.Name, f.reconciler.Name(), tt.expectedRPs)

			// check if the routes of the router are as expected
			expectedRoutes := tt.expectedRoutes
			if expectedRoutes == nil {
				for _, policyAFPaths := range tt.expectedPolicyAFPaths {
					for _, afPaths := range policyAFPaths {
						for pathKey := range afPaths {
							expectedRoutes = append(expectedRoutes, pathKey)
						}
					}
				}
			}
			req.ElementsMatch(expectedRoutes, router.routes(t))

			// the cleanup removes the route policies of the instance
			f.reconciler.Cleanup(testBGPInstance)
			requireDesiredRoutePolicies(t, f.db, f.reconciler.desiredRoutePolicyTable,
				testBGPInstance.Name, f.reconciler.Name(), nil)
		})
	}
}

// The egress IPs the local node gave up have to be withdrawn even if the
// advertisements can't be evaluated: another node is advertising them by then.
func Test_EgressGatewayInvalidAdvertisements(t *testing.T) {
	ipv4Unicast := types.Family{Afi: types.AfiIPv4, Safi: types.SafiUnicast}

	// This selector passes the validation of the API server.
	invalidSelector := &slimv1.LabelSelector{
		MatchExpressions: []slimv1.LabelSelectorRequirement{{
			Key:      "egress",
			Operator: slimv1.LabelSelectorOpIn,
		}},
	}

	prefix := func(addr netip.Addr) string {
		return netip.PrefixFrom(addr, addr.BitLen()).String()
	}

	tests := []struct {
		name string
		// advertisements are the advertisements configured from the start.
		advertisements []*v2.CiliumBGPAdvertisement
		// breakPeerConfig makes the advertisements of the peer impossible
		// to evaluate after the egress IPs have been advertised.
		breakPeerConfig bool
		// expectedErr is the error expected from the reconciliations.
		expectedErr string
	}{
		{
			name: "advertisement with an invalid selector",
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&slimv1.LabelSelector{}),
				func() *v2.CiliumBGPAdvertisement {
					advert := redEgressGatewayAdvert(invalidSelector)
					advert.Name = "invalid-egress-gateway-advertisement"
					return advert
				}(),
			},
			expectedErr: "failed to convert label selector",
		},
		{
			name: "peer configuration with an invalid selector",
			advertisements: []*v2.CiliumBGPAdvertisement{
				redEgressGatewayAdvert(&slimv1.LabelSelector{}),
			},
			breakPeerConfig: true,
			expectedErr:     "values set can't be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := require.New(t)

			f := newEgressGatewayTestFixture(t, []*v2.CiliumBGPPeerConfig{redPeerConfigV4}, tt.advertisements)

			testBGPInstance := instance.NewFakeBGPInstance()
			router := &egressGatewayTestRouter{Router: testBGPInstance.Router}
			testBGPInstance.Router = router
			req.NoError(f.reconciler.Init(testBGPInstance))
			t.Cleanup(func() {
				f.reconciler.Cleanup(testBGPInstance)
			})

			reconcileParams := ReconcileParams{
				BGPInstance: testBGPInstance,
				DesiredConfig: &v2.CiliumBGPNodeInstance{
					Name:     "bgp-65001",
					LocalASN: ptr.To[int64](65001),
					Peers:    []v2.CiliumBGPNodePeer{redPeerV465001},
				},
				CiliumNode: &v2.CiliumNode{
					ObjectMeta: metav1.ObjectMeta{
						Name: "Test Node",
					},
				},
			}
			// reconcile runs a reconciliation which is expected to fail.
			reconcile := func() {
				t.Helper()
				err := f.reconciler.Reconcile(context.Background(), reconcileParams)
				req.ErrorContains(err, tt.expectedErr)
				// The error does not keep the other reconcilers from running.
				req.NotErrorIs(err, ErrAbortReconcile)
			}
			setGateways := func(gateways ...*egwTables.Gateway) {
				t.Helper()
				tx := f.db.WriteTxn(f.gateways)
				defer tx.Abort()
				for _, gw := range gateways {
					_, _, err := f.gateways.Insert(tx, gw)
					req.NoError(err)
				}
				tx.Commit()
			}

			// The local node is the active gateway of both policies. The
			// valid advertisement is not affected by the invalid one.
			setGateways(
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, blueEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive),
			)
			if tt.breakPeerConfig {
				req.NoError(f.reconciler.Reconcile(context.Background(), reconcileParams))
			} else {
				reconcile()
			}
			req.Equal([]string{prefix(redEgressIPv4), prefix(blueEgressIPv4)}, router.routes(t))
			requireDesiredRoutePolicies(t, f.db, f.reconciler.desiredRoutePolicyTable,
				testBGPInstance.Name, f.reconciler.Name(), []*bgpTables.DesiredRoutePolicy{
					egressGatewayRoutePolicy(redPeerV465001, redEgressPolicyName, "65000:400", redEgressIPv4),
					egressGatewayRoutePolicy(redPeerV465001, blueEgressPolicyName, "65000:400", blueEgressIPv4),
				})

			if tt.breakPeerConfig {
				peerConfig := redPeerConfigV4.DeepCopy()
				peerConfig.Spec.Families[0].Advertisements = invalidSelector
				f.peerConfigs.Upsert(peerConfig)
			}

			// Another node takes over the red policy.
			setGateways(
				egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
			)
			reconcile()

			// The egress IP of the red policy is withdrawn, the one of the
			// blue policy is still advertised.
			req.Equal([]string{prefix(blueEgressIPv4)}, router.routes(t))
			policyAFPaths := f.reconciler.getMetadata(testBGPInstance).PolicyAFPaths
			req.Len(policyAFPaths, 1)
			req.Contains(policyAFPaths[blueEgressPolicyKey][ipv4Unicast], prefix(blueEgressIPv4))

			// The local node also stops being the active gateway of the
			// blue policy.
			setGateways(
				egressGatewayRow(blueEgressPolicyName, 0, blueEgressPolicyLabels, blueEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby),
			)
			reconcile()
			req.Empty(router.routes(t))
			req.Empty(f.reconciler.getMetadata(testBGPInstance).PolicyAFPaths)
		})
	}
}

// The reconciliation does not proceed to the configuration of the peers
// before the egress gateways of the local node are known.
func Test_EgressGatewayNotInitialized(t *testing.T) {
	ipv4Unicast := types.Family{Afi: types.AfiIPv4, Safi: types.SafiUnicast}

	newReconcileParams := func(i *instance.BGPInstance) ReconcileParams {
		return ReconcileParams{
			BGPInstance: i,
			DesiredConfig: &v2.CiliumBGPNodeInstance{
				Name:     "bgp-65001",
				LocalASN: ptr.To[int64](65001),
				Peers:    []v2.CiliumBGPNodePeer{redPeerV465001},
			},
			CiliumNode: &v2.CiliumNode{
				ObjectMeta: metav1.ObjectMeta{
					Name: "Test Node",
				},
			},
		}
	}

	t.Run("egress gateways are advertised", func(t *testing.T) {
		req := require.New(t)

		f := newEgressGatewayTestFixture(t,
			[]*v2.CiliumBGPPeerConfig{redPeerConfigV4},
			[]*v2.CiliumBGPAdvertisement{redEgressGatewayAdvert(&redEgressLabelSelector)},
			withUninitializedGateways,
		)

		testBGPInstance := instance.NewFakeBGPInstance()
		req.NoError(f.reconciler.Init(testBGPInstance))
		t.Cleanup(func() {
			f.reconciler.Cleanup(testBGPInstance)
		})
		reconcileParams := newReconcileParams(testBGPInstance)

		// The reconciliation is aborted for as long as the egress gateways
		// table is not initialized.
		err := f.reconciler.Reconcile(context.Background(), reconcileParams)
		req.ErrorIs(err, errEgressGatewaysNotInitialized)
		req.ErrorIs(err, ErrAbortReconcile)

		select {
		case <-f.signaler.Sig:
			t.Fatal("unexpected reconciliation before the egress gateways table is initialized")
		case <-time.After(100 * time.Millisecond):
		}

		// The egress gateway manager initializes the table together with
		// the gateways it knows about by then.
		tx := f.db.WriteTxn(f.gateways)
		_, _, err = f.gateways.Insert(tx, egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleActive))
		req.NoError(err)
		f.gatewaysInitialized(tx)
		tx.Commit()

		// The BGP reconciliation is triggered, and now goes through.
		select {
		case <-f.signaler.Sig:
		case <-time.After(5 * time.Second):
			t.Fatal("no reconciliation after the egress gateways table has been initialized")
		}
		req.NoError(f.reconciler.Reconcile(context.Background(), reconcileParams))
		req.Contains(f.reconciler.getMetadata(testBGPInstance).PolicyAFPaths[redEgressPolicyKey][ipv4Unicast],
			netip.PrefixFrom(redEgressIPv4, 32).String())
	})

	t.Run("egress gateways are not advertised", func(t *testing.T) {
		req := require.New(t)

		// The peers of a node which does not advertise any egress gateway
		// do not have to wait for them.
		f := newEgressGatewayTestFixture(t,
			[]*v2.CiliumBGPPeerConfig{redPeerConfigV4},
			[]*v2.CiliumBGPAdvertisement{redAdvertWithSelector(&redEgressLabelSelector)},
			withUninitializedGateways,
		)

		testBGPInstance := instance.NewFakeBGPInstance()
		req.NoError(f.reconciler.Init(testBGPInstance))
		t.Cleanup(func() {
			f.reconciler.Cleanup(testBGPInstance)
		})

		req.NoError(f.reconciler.Reconcile(context.Background(), newReconcileParams(testBGPInstance)))
	})
}

func Test_EgressGatewayChangeTracker(t *testing.T) {
	req := require.New(t)

	f := newEgressGatewayTestFixture(t, nil, nil)

	requireSignal := func(msg string) {
		t.Helper()
		select {
		case <-f.signaler.Sig:
		case <-time.After(5 * time.Second):
			t.Fatal(msg)
		}
	}
	requireNoSignal := func(msg string) {
		t.Helper()
		select {
		case <-f.signaler.Sig:
			t.Fatal(msg)
		case <-time.After(100 * time.Millisecond):
		}
	}

	requireNoSignal("unexpected reconciliation without any egress gateway")

	// The BGP reconciliation is triggered when the local node becomes the
	// active gateway, ...
	gw := egressGatewayRow(redEgressPolicyName, 0, redEgressPolicyLabels, redEgressIPv4, v2.EgressGatewayHAModeBGP, egwTables.GatewayRoleStandby)
	tx := f.db.WriteTxn(f.gateways)
	_, _, err := f.gateways.Insert(tx, gw)
	req.NoError(err)
	tx.Commit()
	requireSignal("no reconciliation after an egress gateway has been added")

	active := *gw
	active.Role = egwTables.GatewayRoleActive
	tx = f.db.WriteTxn(f.gateways)
	_, _, err = f.gateways.Insert(tx, &active)
	req.NoError(err)
	tx.Commit()
	requireSignal("no reconciliation after the local node became the active gateway")

	// ... and when it stops being a gateway.
	tx = f.db.WriteTxn(f.gateways)
	_, _, err = f.gateways.Delete(tx, &active)
	req.NoError(err)
	tx.Commit()
	requireSignal("no reconciliation after an egress gateway has been removed")

	requireNoSignal("unexpected reconciliation without any change")
}

func Test_EgressGatewayReconcilerDisabled(t *testing.T) {
	db := statedb.New()
	gateways, err := egwTables.NewGatewayTable(db)
	require.NoError(t, err)

	// The reconciler is not created when the BGP control plane is disabled.
	out := NewEgressGatewayReconciler(EgressGatewayReconcilerIn{
		Logger:       hivetest.Logger(t),
		BGPConfig:    config.BGPConfig{Enable: false},
		DB:           db,
		GatewayTable: gateways,
	})
	require.Nil(t, out.Reconciler)

	// The reconciler is not created without the egress gateways table.
	out = NewEgressGatewayReconciler(EgressGatewayReconcilerIn{
		Logger:    hivetest.Logger(t),
		BGPConfig: config.BGPConfig{Enable: true},
		DB:        db,
	})
	require.Nil(t, out.Reconciler)
}
