// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/time"
)

func TestHAConfig_validate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(c *HAConfig)
		wantErr string
	}{
		{
			name:   "defaults",
			modify: func(c *HAConfig) {},
		},
		{
			name: "short timings",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 4 * time.Second
				c.EgressGatewayHARenewDeadline = 1500 * time.Millisecond
				c.EgressGatewayHARetryPeriod = 500 * time.Millisecond
			},
		},
		{
			name: "retry period too short",
			modify: func(c *HAConfig) {
				c.EgressGatewayHARetryPeriod = 50 * time.Millisecond
			},
			wantErr: "--" + EgressGatewayHARetryPeriod + " must be at least 100ms",
		},
		{
			name: "lease duration is not a whole number of seconds",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 15500 * time.Millisecond
			},
			wantErr: "--" + EgressGatewayHALeaseDuration + " must be a whole number of seconds",
		},
		{
			name: "lease duration is zero",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 0
			},
			wantErr: "--" + EgressGatewayHALeaseDuration + " must be a whole number of seconds",
		},
		{
			name: "renew deadline does not leave room for a retry",
			modify: func(c *HAConfig) {
				c.EgressGatewayHARenewDeadline = 2400 * time.Millisecond
			},
			wantErr: "--" + EgressGatewayHARenewDeadline + " must be greater than --" + EgressGatewayHARetryPeriod,
		},
		{
			name: "renew deadline leaves room for a retry",
			modify: func(c *HAConfig) {
				c.EgressGatewayHARenewDeadline = 2401 * time.Millisecond
			},
		},
		{
			name: "lease expires before the active gateway gives up",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 13 * time.Second
			},
			wantErr: "--" + EgressGatewayHALeaseDuration + " must be at least the sum of",
		},
		{
			name: "lease expires right after the active gateway gives up",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 14 * time.Second
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := defaultHAConfig
			tt.modify(&config)

			err := config.validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestHAGroupKey(t *testing.T) {
	in := func(key string, values ...string) slimv1.LabelSelectorRequirement {
		return slimv1.LabelSelectorRequirement{
			Key:      key,
			Operator: slimv1.LabelSelectorOpIn,
			Values:   values,
		}
	}

	t.Run("empty selectors", func(t *testing.T) {
		assert.Empty(t, haGroupKey(nil))
		assert.Empty(t, haGroupKey(&slimv1.LabelSelector{}))
	})

	// All the selectors of a set select the same nodes and must hence have
	// the same key. The keys of different sets must differ.
	sets := [][]*slimv1.LabelSelector{
		{
			{MatchLabels: map[string]string{"zone": "a"}},
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a")}},
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a", "a")}},
			{
				MatchLabels:      map[string]string{"zone": "a"},
				MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a")},
			},
		},
		{
			{MatchLabels: map[string]string{"zone": "b"}},
		},
		{
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a", "b")}},
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "b", "a")}},
		},
		{
			{MatchLabels: map[string]string{"zone": "a", "egress": "true"}},
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a"), in("egress", "true")}},
			{MatchExpressions: []slimv1.LabelSelectorRequirement{in("egress", "true"), in("zone", "a")}},
			{
				MatchLabels:      map[string]string{"egress": "true"},
				MatchExpressions: []slimv1.LabelSelectorRequirement{in("zone", "a")},
			},
		},
		{
			{MatchExpressions: []slimv1.LabelSelectorRequirement{{
				Key:      "zone",
				Operator: slimv1.LabelSelectorOpNotIn,
				Values:   []string{"a"},
			}}},
		},
		{
			{MatchExpressions: []slimv1.LabelSelectorRequirement{{
				Key:      "zone",
				Operator: slimv1.LabelSelectorOpExists,
			}}},
		},
		{
			{MatchExpressions: []slimv1.LabelSelectorRequirement{{
				Key:      "zone",
				Operator: slimv1.LabelSelectorOpDoesNotExist,
			}}},
		},
	}

	keys := make(map[string]int)
	for i, set := range sets {
		key := haGroupKey(set[0])
		assert.NotEmpty(t, key, "set %d", i)
		for j, selector := range set {
			assert.Equal(t, key, haGroupKey(selector), "set %d, selector %d", i, j)
		}

		other, found := keys[key]
		assert.False(t, found, "sets %d and %d have the same key %q", other, i, key)
		keys[key] = i
	}
}

func TestHALeaseName(t *testing.T) {
	long := strings.Repeat("topology.kubernetes.io/zone In (a,b,c);", 10)

	groups := []string{
		"",
		"egress-gateway In (true)",
		"egress-gateway In (false)",
		"Egress-Gateway In (true)",
		"egress.gateway In (true)",
		"kubernetes.io/hostname In (worker-1,worker-2)",
		"zone Exists ()",
		"---",
		long,
		long + "x",
	}

	names := make(map[string]string)
	for _, group := range groups {
		name := haLeaseName(group)

		assert.True(t, strings.HasPrefix(name, haLeasePrefix), "name %q of group %q", name, group)
		assert.LessOrEqual(t, len(name), haLeaseNameMaxLen, "name %q of group %q", name, group)
		assert.Empty(t, validation.IsDNS1123Label(name), "name %q of group %q", name, group)
		assert.Equal(t, name, haLeaseName(group), "name of group %q is not stable", group)

		other, found := names[name]
		assert.False(t, found, "groups %q and %q have the same name %q", other, group, name)
		names[name] = group
	}

	// The names are part of the contract between the agents of a cluster:
	// they must not change from one version to the next.
	assert.Equal(t, "cilium-egw-ha-all-e3b0c44298", haLeaseName(""))
	assert.Equal(t, "cilium-egw-ha-egress-gateway-in-true-c6eb3b2316", haLeaseName("egress-gateway In (true)"))
}

func TestParseCEGP_highAvailability(t *testing.T) {
	nodeSelector := &slimv1.LabelSelector{
		MatchLabels: map[string]string{"egress-gateway": "true"},
	}
	group := haGroupKey(nodeSelector)

	tests := []struct {
		name    string
		gateway v2.EgressGateway
		want    *haGatewayConfig
		wantErr string
	}{
		{
			name: "not highly available",
			gateway: v2.EgressGateway{
				NodeSelector: nodeSelector,
				EgressIP:     "192.0.2.100",
			},
		},
		{
			name: "L2 mode",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeL2, group: group},
		},
		{
			name: "L2 mode with an interface",
			gateway: v2.EgressGateway{
				NodeSelector: nodeSelector,
				EgressIP:     "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{
					Mode:      v2.EgressGatewayHAModeL2,
					Interface: "eth1",
				},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeL2, iface: "eth1", group: group},
		},
		{
			name: "L2 mode with an IPv6 egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "2001:db8::100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeL2, group: group},
		},
		{
			name: "BGP mode",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeBGP, group: group},
		},
		{
			name: "no egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			wantErr: "highly available gateways must specify an egress IP",
		},
		{
			name: "invalid egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.300",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			wantErr: "failed to parse egress IP 192.0.2.300",
		},
		{
			name: "interface of the gateway",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				Interface:        "eth1",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			wantErr: "highly available gateways can't specify an interface, use highAvailability.interface instead",
		},
		{
			name: "interface of the gateway and egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				Interface:        "eth1",
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeL2},
			},
			wantErr: "highly available gateways can't specify an interface, use highAvailability.interface instead",
		},
		{
			name: "BGP mode with an interface",
			gateway: v2.EgressGateway{
				NodeSelector: nodeSelector,
				EgressIP:     "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{
					Mode:      v2.EgressGatewayHAModeBGP,
					Interface: "eth1",
				},
			},
			wantErr: "highAvailability.interface can only be set in L2 mode",
		},
		{
			name: "unknown mode",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: "VRRP"},
			},
			wantErr: `unknown high availability mode "VRRP"`,
		},
		{
			name: "no mode",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{},
			},
			wantErr: `unknown high availability mode ""`,
		},
	}

	newPolicy := func(gateway v2.EgressGateway) *v2.CiliumEgressGatewayPolicy {
		return &v2.CiliumEgressGatewayPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy"},
			Spec: v2.CiliumEgressGatewayPolicySpec{
				Selectors: []v2.EgressRule{{
					PodSelector: &slimv1.LabelSelector{
						MatchLabels: map[string]string{"app": "test"},
					},
				}},
				DestinationCIDRs: []iputil.Prefix{iputil.PrefixFrom(netip.MustParsePrefix("0.0.0.0/0"))},
			},
		}
	}

	for _, tt := range tests {
		// The gateway is parsed the same way whether it is the only one of
		// the policy or part of a list.
		t.Run(tt.name+"/egressGateway", func(t *testing.T) {
			cegp := newPolicy(tt.gateway)
			cegp.Spec.EgressGateway = &tt.gateway

			config, err := ParseCEGP(cegp)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, config.policyGwConfigs, 1)
			assert.Equal(t, tt.want, config.policyGwConfigs[0].ha)
			assert.Equal(t, tt.want != nil, config.isHighlyAvailable())
		})

		t.Run(tt.name+"/egressGateways", func(t *testing.T) {
			regular := v2.EgressGateway{
				NodeSelector: &slimv1.LabelSelector{
					MatchLabels: map[string]string{"egress-gateway": "regular"},
				},
				EgressIP: "192.0.2.200",
			}
			cegp := newPolicy(tt.gateway)
			cegp.Spec.EgressGateways = []v2.EgressGateway{regular, tt.gateway}

			config, err := ParseCEGP(cegp)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, config.policyGwConfigs, 2)
			assert.Nil(t, config.policyGwConfigs[0].ha)
			assert.Equal(t, tt.want, config.policyGwConfigs[1].ha)
			assert.Equal(t, tt.want != nil, config.isHighlyAvailable())
		})
	}
}

func TestHAManager_resolveL2Interface(t *testing.T) {
	const (
		eth0 = iota + 1
		eth1
		eth2
		down
		lowerDown
		unknown
		haDevice
	)

	// The devices table holds the operational state the way it is rendered
	// by the netlink package.
	operState := func(state netlink.LinkOperState) string {
		return state.String()
	}

	devices := []*tables.Device{
		{Index: eth0, Name: "eth0", Flags: net.FlagUp, OperStatus: operState(netlink.OperUp)},
		{Index: eth1, Name: "eth1", Flags: net.FlagUp, OperStatus: operState(netlink.OperUp)},
		{Index: eth2, Name: "eth2", Flags: net.FlagUp, OperStatus: operState(netlink.OperUp)},
		{Index: down, Name: "down", OperStatus: operState(netlink.OperDown)},
		{Index: lowerDown, Name: "lowerdown", Flags: net.FlagUp, OperStatus: operState(netlink.OperLowerLayerDown)},
		{Index: unknown, Name: "unknown", Flags: net.FlagUp, OperStatus: operState(netlink.OperUnknown)},
		{Index: haDevice, Name: defaults.EgressGatewayHADevice, Flags: net.FlagUp, OperStatus: operState(netlink.OperUnknown)},
	}

	route := func(linkIndex int, dst string, opts ...func(*tables.Route)) *tables.Route {
		r := &tables.Route{
			Table:     tables.RT_TABLE_MAIN,
			LinkIndex: linkIndex,
			Type:      tables.RTN_UNICAST,
			Scope:     tables.RT_SCOPE_LINK,
			Dst:       netip.MustParsePrefix(dst),
		}
		for _, opt := range opts {
			opt(r)
		}
		return r
	}
	via := func(gw string) func(*tables.Route) {
		return func(r *tables.Route) {
			r.Gw = netip.MustParseAddr(gw)
			r.Scope = tables.RT_SCOPE_UNIVERSE
		}
	}
	priority := func(priority int) func(*tables.Route) {
		return func(r *tables.Route) { r.Priority = priority }
	}
	table := func(table tables.RouteTable) func(*tables.Route) {
		return func(r *tables.Route) { r.Table = table }
	}
	routeType := func(typ tables.RouteType) func(*tables.Route) {
		return func(r *tables.Route) { r.Type = typ }
	}
	scope := func(scope tables.RouteScope) func(*tables.Route) {
		return func(r *tables.Route) { r.Scope = scope }
	}

	tests := []struct {
		name   string
		routes []*tables.Route
		ip     string
		iface  string

		wantName  string
		wantIndex int
		wantErr   string
	}{
		{
			name:      "configured interface",
			ip:        "192.0.2.100",
			iface:     "eth1",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "configured interface wins over the routes",
			routes: []*tables.Route{
				route(eth0, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			iface:     "eth1",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name:    "configured interface does not exist",
			ip:      "192.0.2.100",
			iface:   "eth9",
			wantErr: "interface eth9 not found",
		},
		{
			name:      "configured interface is administratively down",
			ip:        "192.0.2.100",
			iface:     "down",
			wantName:  "down",
			wantIndex: down,
			wantErr:   "interface down is down",
		},
		{
			name:      "configured interface has no carrier",
			ip:        "192.0.2.100",
			iface:     "lowerdown",
			wantName:  "lowerdown",
			wantIndex: lowerDown,
			wantErr:   "interface lowerdown is down",
		},
		{
			name:      "configured interface does not report its state",
			ip:        "192.0.2.100",
			iface:     "unknown",
			wantName:  "unknown",
			wantIndex: unknown,
		},
		{
			name: "interface connected to the network of the egress IP",
			routes: []*tables.Route{
				route(eth0, "0.0.0.0/0", via("198.51.100.254")),
				route(eth0, "198.51.100.0/24"),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "interface connected to the network of the egress IP is down",
			routes: []*tables.Route{
				route(eth0, "0.0.0.0/0", via("198.51.100.254")),
				route(lowerDown, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "lowerdown",
			wantIndex: lowerDown,
			wantErr:   "interface lowerdown is down",
		},
		{
			name: "most specific network wins",
			routes: []*tables.Route{
				route(eth0, "192.0.2.0/24"),
				route(eth1, "192.0.2.96/27"),
				route(eth2, "192.0.2.0/25"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "lowest priority wins among equal networks",
			routes: []*tables.Route{
				route(eth0, "192.0.2.0/24", priority(200)),
				route(eth1, "192.0.2.0/24", priority(100)),
				route(eth2, "192.0.2.0/24", priority(300)),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "lowest interface index wins among equal routes",
			routes: []*tables.Route{
				route(eth2, "192.0.2.0/24"),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "network reachable through a router is not connected",
			routes: []*tables.Route{
				route(eth0, "198.51.100.0/24"),
				route(eth1, "192.0.2.0/24", via("203.0.113.1")),
				route(eth1, "203.0.113.0/24"),
			},
			ip:      "192.0.2.100",
			wantErr: "no interface connected to the network of 192.0.2.100 found, set highAvailability.interface",
		},
		{
			name: "interface of the default route is not used as fallback",
			routes: []*tables.Route{
				route(eth1, "0.0.0.0/0", via("198.51.100.254")),
				route(eth1, "198.51.100.0/24"),
				route(eth0, "203.0.113.0/24"),
			},
			ip:      "192.0.2.100",
			wantErr: "no interface connected to the network of 192.0.2.100 found, set highAvailability.interface",
		},
		{
			name: "default route without a router is a connected network",
			routes: []*tables.Route{
				route(eth0, "0.0.0.0/0", via("198.51.100.254"), priority(100)),
				route(eth1, "0.0.0.0/0", priority(200)),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "more specific network wins over a default route without a router",
			routes: []*tables.Route{
				route(eth0, "0.0.0.0/0", priority(1)),
				route(eth1, "192.0.2.0/24", priority(1000)),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name:    "no routes",
			ip:      "192.0.2.100",
			wantErr: "no interface connected to the network of 192.0.2.100 found, set highAvailability.interface",
		},
		{
			name: "no matching route",
			routes: []*tables.Route{
				route(eth0, "198.51.100.0/24"),
				route(eth1, "203.0.113.0/24", via("198.51.100.254")),
				route(eth1, "::/0", via("2001:db8::1")),
				route(eth1, "2001:db8::/64"),
			},
			ip:      "192.0.2.100",
			wantErr: "no interface connected to the network of 192.0.2.100 found, set highAvailability.interface",
		},
		{
			name: "only the main routing table is used",
			routes: []*tables.Route{
				route(eth0, "192.0.2.0/24", table(tables.RT_TABLE_LOCAL)),
				route(eth0, "192.0.2.100/32", table(tables.RT_TABLE_LOCAL), routeType(tables.RTN_LOCAL), scope(tables.RT_SCOPE_HOST)),
				route(eth2, "192.0.2.0/24", table(2004)),
				route(eth2, "0.0.0.0/0", table(2004), via("192.0.2.1")),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "only unicast routes are used",
			routes: []*tables.Route{
				route(eth0, "192.0.2.0/25", routeType(tables.RTN_BLACKHOLE)),
				route(eth2, "192.0.2.0/26", routeType(tables.RTN_UNREACHABLE)),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "routes of unknown interfaces are ignored",
			routes: []*tables.Route{
				route(100, "192.0.2.0/25"),
				route(0, "192.0.2.0/26"),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "routes of the device used in BGP mode are ignored",
			routes: []*tables.Route{
				route(haDevice, "192.0.2.100/32"),
				route(haDevice, "0.0.0.0/0", priority(1)),
				route(eth1, "192.0.2.0/24"),
			},
			ip:        "192.0.2.100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "IPv6: interface connected to the network of the egress IP",
			routes: []*tables.Route{
				route(eth0, "::/0", via("fe80::1"), priority(1024)),
				route(eth0, "2001:db8:1::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
				route(eth1, "2001:db8:2::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
				route(eth0, "fe80::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
				route(eth1, "fe80::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
				route(eth2, "0.0.0.0/0", via("198.51.100.254")),
			},
			ip:        "2001:db8:2::100",
			wantName:  "eth1",
			wantIndex: eth1,
		},
		{
			name: "IPv6: interface of the default route is not used as fallback",
			routes: []*tables.Route{
				route(eth1, "::/0", via("fe80::1"), priority(1024)),
				route(eth1, "2001:db8:1::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
				route(eth0, "0.0.0.0/0", via("198.51.100.254")),
				route(eth0, "192.0.2.0/24"),
			},
			ip:      "2001:db8:2::100",
			wantErr: "no interface connected to the network of 2001:db8:2::100 found, set highAvailability.interface",
		},
		{
			name: "IPv6: no matching route",
			routes: []*tables.Route{
				route(eth0, "0.0.0.0/0"),
				route(eth1, "2001:db8:1::/64", scope(tables.RT_SCOPE_UNIVERSE), priority(256)),
			},
			ip:      "2001:db8:2::100",
			wantErr: "no interface connected to the network of 2001:db8:2::100 found, set highAvailability.interface",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := statedb.New()
			deviceTable, err := tables.NewDeviceTable(db)
			require.NoError(t, err)
			routeTable, err := tables.NewRouteTable(db)
			require.NoError(t, err)

			txn := db.WriteTxn(deviceTable, routeTable)
			for _, dev := range devices {
				_, _, err := deviceTable.Insert(txn, dev)
				require.NoError(t, err)
			}
			for _, r := range tt.routes {
				_, _, err := routeTable.Insert(txn, r)
				require.NoError(t, err)
			}
			txn.Commit()

			ha := &haManager{
				manager: &Manager{
					db:          db,
					deviceTable: deviceTable,
				},
				routeTable: routeTable,
			}

			name, index, reason := ha.resolveL2Interface(db.ReadTxn(), netip.MustParseAddr(tt.ip), tt.iface)
			assert.Equal(t, tt.wantName, name)
			assert.Equal(t, tt.wantIndex, index)
			assert.Equal(t, tt.wantErr, reason)
		})
	}
}
