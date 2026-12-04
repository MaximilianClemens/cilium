// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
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
				c.EgressGatewayHALeaseDuration = 5 * time.Second
				c.EgressGatewayHARenewDeadline = 1500 * time.Millisecond
				c.EgressGatewayHARetryPeriod = 500 * time.Millisecond
			},
		},
		{
			// The lifetime of the egress IPs would always be shorter than
			// the second the kernel needs at least.
			name: "egress IPs can never be assigned",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 3 * time.Second
				c.EgressGatewayHARenewDeadline = 500 * time.Millisecond
				c.EgressGatewayHARetryPeriod = 200 * time.Millisecond
			},
			wantErr: "--" + EgressGatewayHALeaseDuration + " must be at least the sum of",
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
			// The lifetime of the egress IPs is cut down to whole seconds.
			name: "egress IPs expire before the active gateway gives up",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 14 * time.Second
			},
			wantErr: "--" + EgressGatewayHALeaseDuration + " must be at least the sum of --" +
				EgressGatewayHARenewDeadline + ", --" + EgressGatewayHARetryPeriod + " and 3s (15s)",
		},
		{
			name: "egress IPs expire when the active gateway gives up",
			modify: func(c *HAConfig) {
				c.EgressGatewayHALeaseDuration = 15 * time.Second
				c.EgressGatewayHARenewDeadline = 10 * time.Second
				c.EgressGatewayHARetryPeriod = 2 * time.Second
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
			name: "BGP mode",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeBGP, group: group},
		},
		{
			name: "BGP mode with an IPv6 egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "2001:db8::100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			want: &haGatewayConfig{mode: v2.EgressGatewayHAModeBGP, group: group},
		},
		{
			name: "no egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "highly available gateways must specify an egress IP",
		},
		{
			name: "invalid egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "192.0.2.300",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "failed to parse egress IP 192.0.2.300",
		},
		{
			name: "unspecified egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "0.0.0.0",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "egress IP 0.0.0.0 of a highly available gateway must be a unicast address",
		},
		{
			name: "loopback egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "127.0.0.1",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "egress IP 127.0.0.1 of a highly available gateway must be a unicast address",
		},
		{
			name: "multicast egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "224.0.0.1",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "egress IP 224.0.0.1 of a highly available gateway must be a unicast address",
		},
		{
			name: "link-local egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				EgressIP:         "fe80::1",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "egress IP fe80::1 of a highly available gateway must be a unicast address",
		},
		{
			name: "interface of the gateway",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				Interface:        "eth1",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "highly available gateways can't specify an interface",
		},
		{
			name: "interface of the gateway and egress IP",
			gateway: v2.EgressGateway{
				NodeSelector:     nodeSelector,
				Interface:        "eth1",
				EgressIP:         "192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
			wantErr: "highly available gateways can't specify an interface",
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

func TestParseCEGP_mappedEgressIP(t *testing.T) {
	// An IPv4-mapped IPv6 address is the same address as the IPv4 address it
	// maps: both forms have to be treated as the same egress IP.
	cegp := &v2.CiliumEgressGatewayPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "policy"},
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
				EgressIP:         "::ffff:192.0.2.100",
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
			},
		},
	}

	config, err := ParseCEGP(cegp)
	require.NoError(t, err)
	require.Len(t, config.policyGwConfigs, 1)
	assert.Equal(t, netip.MustParseAddr("192.0.2.100"), config.policyGwConfigs[0].egressIP)
}

// haTestPolicy describes a policy with a single highly available gateway.
type haTestPolicy struct {
	name       string
	created    time.Time
	egressIP   string
	mode       v2.EgressGatewayHAMode
	nodeLabels map[string]string
}

func (p haTestPolicy) config(t *testing.T) *PolicyConfig {
	t.Helper()

	config, err := ParseCEGP(&v2.CiliumEgressGatewayPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:              p.name,
			CreationTimestamp: metav1.NewTime(p.created),
		},
		Spec: v2.CiliumEgressGatewayPolicySpec{
			Selectors: []v2.EgressRule{{
				PodSelector: &slimv1.LabelSelector{
					MatchLabels: map[string]string{"app": "test"},
				},
			}},
			DestinationCIDRs: []iputil.Prefix{iputil.PrefixFrom(netip.MustParsePrefix("0.0.0.0/0"))},
			EgressGateway: &v2.EgressGateway{
				NodeSelector:     &slimv1.LabelSelector{MatchLabels: p.nodeLabels},
				EgressIP:         p.egressIP,
				HighAvailability: &v2.EgressGatewayHighAvailability{Mode: p.mode},
			},
		},
	})
	require.NoError(t, err)
	return config
}

// newTestHAManager returns a manager of highly available gateways which knows
// about the given policies, for the tests of the functions which only depend
// on the policies.
func newTestHAManager(t *testing.T, policies ...haTestPolicy) *haManager {
	t.Helper()

	m := &Manager{policyConfigs: make(map[policyID]*PolicyConfig)}
	for _, p := range policies {
		config := p.config(t)
		m.policyConfigs[config.id] = config
	}

	return &haManager{
		logger:                hivetest.Logger(t),
		manager:               m,
		config:                defaultHAConfig,
		addressLifetimeMargin: haAddressLifetimeMargin,
		groups:                make(map[string]*haGroup),
		entries:               make(map[haEntryKey]*haEntry),
		owners:                make(map[netip.Addr]haAddressOwner),
	}
}

func TestHAManager_buildGroups(t *testing.T) {
	const egressIP = "198.51.100.10"

	var (
		older = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		newer = older.Add(time.Hour)

		// The key of the group of zone a sorts before the one of zone b.
		zoneA = map[string]string{"zone": "a"}
		zoneB = map[string]string{"zone": "b"}
	)

	entryKey := func(policy string) haEntryKey {
		return haEntryKey{policy: policyID{Name: policy}}
	}

	tests := []struct {
		name     string
		policies []haTestPolicy

		// wantOwner is the policy whose group the egress IP belongs to.
		wantOwner string
		// wantConflicts are the policies which can't use the egress IP.
		wantConflicts []string
	}{
		{
			name: "single policy",
			policies: []haTestPolicy{
				{name: "policy1", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
			},
			wantOwner: "policy1",
		},
		{
			name: "oldest policy wins, whatever its name",
			policies: []haTestPolicy{
				{name: "policy1", created: newer, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
				{name: "policy2", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneB},
			},
			wantOwner:     "policy2",
			wantConflicts: []string{"policy1"},
		},
		{
			name: "oldest policy wins, whatever its node selector",
			policies: []haTestPolicy{
				{name: "policy1", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneB},
				{name: "policy2", created: newer, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
			},
			wantOwner:     "policy1",
			wantConflicts: []string{"policy2"},
		},
		{
			name: "name decides among policies of the same age",
			policies: []haTestPolicy{
				{name: "policy2", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
				{name: "policy1", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneB},
			},
			wantOwner:     "policy1",
			wantConflicts: []string{"policy2"},
		},
		{
			name: "policies with the same node selector share the egress IP",
			policies: []haTestPolicy{
				{name: "policy1", created: newer, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
				{name: "policy2", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA},
				{name: "policy3", created: older, mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneB},
			},
			wantOwner:     "policy2",
			wantConflicts: []string{"policy3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.policies {
				tt.policies[i].egressIP = egressIP
			}
			ha := newTestHAManager(t, tt.policies...)

			// The outcome must not depend on what has been computed before.
			for range 2 {
				ha.buildGroupsLocked()

				owner := ha.entries[entryKey(tt.wantOwner)]
				require.NotNil(t, owner)
				addr := owner.group.addrs[netip.MustParseAddr(egressIP)]
				require.NotNil(t, addr, "the egress IP does not belong to the group of %s", tt.wantOwner)
				assert.Equal(t, owner.key, addr.owner)
				assert.Equal(t, owner.mode, addr.mode)

				var conflicts []string
				for _, p := range tt.policies {
					e := ha.entries[entryKey(p.name)]
					require.NotNil(t, e)
					if e.conflict != "" {
						conflicts = append(conflicts, p.name)
						assert.Contains(t, e.conflict, "is already used by policy "+tt.wantOwner)
						assert.NotContains(t, e.group.addrs, netip.MustParseAddr(egressIP))
					}
				}
				assert.ElementsMatch(t, tt.wantConflicts, conflicts)
			}
		})
	}
}

func TestHAManager_bindNotBefore(t *testing.T) {
	var (
		egressIP = netip.MustParseAddr("198.51.100.10")
		zoneA    = map[string]string{"zone": "a"}
		zoneB    = map[string]string{"zone": "b"}
	)

	policy := haTestPolicy{name: "policy1", egressIP: egressIP.String(), mode: v2.EgressGatewayHAModeBGP, nodeLabels: zoneA}
	id := policyID{Name: policy.name}

	ha := newTestHAManager(t, policy)
	leaseDuration := ha.config.EgressGatewayHALeaseDuration
	elector := &haElector{}

	setNodeLabels := func(nodeLabels map[string]string) {
		policy.nodeLabels = nodeLabels
		ha.manager.policyConfigs[id] = policy.config(t)
	}

	// build recomputes the groups, and returns the points in time between
	// which this has happened.
	build := func() (time.Time, time.Time) {
		before := time.Now()
		ha.buildGroupsLocked()
		return before, time.Now()
	}

	// Nothing is known about an egress IP which is seen for the first time:
	// the lease of its group is all it takes to assign it.
	build()
	assert.True(t, ha.bindNotBeforeLocked(egressIP, elector).IsZero())

	// This still holds for as long as the egress IP stays in its group.
	build()
	assert.True(t, ha.bindNotBeforeLocked(egressIP, elector).IsZero())

	// The node selector of the gateway changes: the egress IP moves to a
	// group with another lease. The active node of its previous group may
	// use it until the lease of that group has expired.
	setNodeLabels(zoneB)
	before, after := build()
	notBefore := ha.bindNotBeforeLocked(egressIP, elector)
	assert.WithinRange(t, notBefore, before.Add(leaseDuration), after.Add(leaseDuration))

	build()
	assert.Equal(t, notBefore, ha.bindNotBeforeLocked(egressIP, elector))

	// The policy is deleted and added again: the egress IP is back in the
	// group it has last belonged to.
	delete(ha.manager.policyConfigs, id)
	build()
	setNodeLabels(zoneB)
	build()
	assert.Equal(t, notBefore, ha.bindNotBeforeLocked(egressIP, elector))

	// The policy is deleted, and added again with another node selector. The
	// active node of the previous group stops renewing its lease when the
	// policy is deleted.
	delete(ha.manager.policyConfigs, id)
	before, after = build()
	setNodeLabels(zoneA)
	build()
	notBefore = ha.bindNotBeforeLocked(egressIP, elector)
	assert.WithinRange(t, notBefore, before.Add(leaseDuration), after.Add(leaseDuration))

	// An egress IP which has not been used for the duration of a lease is
	// forgotten about.
	delete(ha.manager.policyConfigs, id)
	build()
	require.Contains(t, ha.owners, egressIP)
	owner := ha.owners[egressIP]
	owner.unused = owner.unused.Add(-leaseDuration)
	ha.owners[egressIP] = owner
	build()
	assert.NotContains(t, ha.owners, egressIP)

	setNodeLabels(zoneB)
	build()
	assert.True(t, ha.bindNotBeforeLocked(egressIP, elector).IsZero())

	// The egress IPs of a lease which has been deleted under its holder are
	// not assigned right away either.
	elector.bindNotBefore = time.Now().Add(leaseDuration)
	assert.Equal(t, elector.bindNotBefore, ha.bindNotBeforeLocked(egressIP, elector))
}

func TestHAManager_resolveCandidacy(t *testing.T) {
	const noDevice = "dummy devices are not supported"

	usable := &haAddress{mode: v2.EgressGatewayHAModeBGP, ifName: defaults.EgressGatewayHADevice, ifIndex: 1000}
	unusable := &haAddress{mode: v2.EgressGatewayHAModeBGP, ifName: defaults.EgressGatewayHADevice, ifErr: noDevice}

	tests := []struct {
		name       string
		noNodeIP   bool
		unselected bool
		addrs      []*haAddress

		wantCandidate bool
		wantStatus    string
	}{
		{
			name:          "all egress IPs can be assigned",
			addrs:         []*haAddress{usable, usable},
			wantCandidate: true,
		},
		{
			name:       "node is not selected",
			unselected: true,
			addrs:      []*haAddress{usable},
		},
		{
			name:       "node has no IPv4 address",
			noNodeIP:   true,
			addrs:      []*haAddress{usable},
			wantStatus: "the local node has no IPv4 address",
		},
		{
			// Another node has to take over all the egress IPs.
			name:       "device used in BGP mode can't be set up",
			addrs:      []*haAddress{unusable, unusable},
			wantStatus: noDevice,
		},
		{
			name:       "one of the egress IPs can't be assigned",
			addrs:      []*haAddress{usable, unusable},
			wantStatus: noDevice,
		},
		{
			// All the egress IPs of the gateways are used by other groups.
			name: "no egress IPs",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ha := newTestHAManager(t)

			localNode := &nodeTypes.Node{Name: "node1"}
			if !tt.noNodeIP {
				localNode.IPAddresses = []nodeTypes.Address{
					{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("172.18.0.3"))},
				}
			}

			g := &haGroup{
				selected: !tt.unselected,
				addrs:    make(map[netip.Addr]*haAddress),
			}
			for i, addr := range tt.addrs {
				addr := *addr
				addr.addr = netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)})
				g.addrs[addr.addr] = &addr
			}

			ha.resolveCandidacyLocked(g, localNode)
			assert.Equal(t, tt.wantCandidate, g.candidate)
			assert.Equal(t, tt.wantStatus, g.status)
		})
	}
}

func TestHAManager_addressLifetime(t *testing.T) {
	ha := newTestHAManager(t)
	ha.config.EgressGatewayHALeaseDuration = 15 * time.Second

	// The lifetime of the egress IPs ends the margin before the lease does.
	const max = 13 * time.Second

	// Nothing can be assigned without a lease.
	assert.LessOrEqual(t, ha.addressLifetime(time.Time{}), time.Duration(0))

	lifetime := ha.addressLifetime(time.Now())
	assert.LessOrEqual(t, lifetime, max)
	assert.Greater(t, lifetime, max-time.Second)

	// The lifetime is counted from the point in time at which the renewal of
	// the lease has been started, not from the one at which it is applied.
	lifetime = ha.addressLifetime(time.Now().Add(-5 * time.Second))
	assert.LessOrEqual(t, lifetime, max-5*time.Second)
	assert.Greater(t, lifetime, max-6*time.Second)

	// The egress IPs are gone before the lease has expired.
	assert.Less(t, ha.addressLifetime(time.Now().Add(-max)), time.Second)
	assert.Negative(t, ha.addressLifetime(time.Now().Add(-15*time.Second)))
}
