// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sTesting "k8s.io/client-go/testing"

	"github.com/cilium/cilium/pkg/datapath/tables"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	iputil "github.com/cilium/cilium/pkg/ip"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sFake "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTypes "github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

// The tests in this file run the agents of several nodes against a single
// lease API, and check that an egress IP is never assigned to two nodes at the
// same time while the gateway is handed over from one node to another.

const (
	haTestPolicyName = "policy1"
	haTestEgressIP   = "198.51.100.10"
	haTestNamespace  = "kube-system"

	// haTestTimeout is how long the tests wait for the cluster to reach a
	// state.
	haTestTimeout = 30 * time.Second
)

// haTestConfig are the timings of the elections of the tests: as short as
// they can be.
var haTestConfig = HAConfig{
	EnableEgressGatewayHA:        true,
	EgressGatewayHALeaseDuration: 5 * time.Second,
	EgressGatewayHARenewDeadline: 1500 * time.Millisecond,
	EgressGatewayHARetryPeriod:   500 * time.Millisecond,
}

var haTestLeaseResource = coordinationv1.Resource("leases")

// haTestCluster is a set of agents which share a lease API.
type haTestCluster struct {
	t      *testing.T
	logger *slog.Logger

	// mu protects the leases and the addresses.
	mu lock.Mutex

	agents []*haTestAgent

	// resourceVersion is the resource version of the last write of a lease.
	resourceVersion int

	leases map[string]*coordinationv1.Lease

	// renewed are the points in time at which the nodes have last acquired
	// or renewed a lease.
	renewed map[string]time.Time

	// addresses are the points in time until which the egress IP stays
	// assigned to the nodes, the way the kernel handles the lifetime of an
	// address.
	addresses map[string]time.Time

	// freed is the point in time at which the egress IP has last been
	// removed from a node, or has expired on it.
	freed time.Time

	// handovers are the amounts of time for which the egress IP has not been
	// assigned to any node before it has been assigned to another one.
	handovers []time.Duration

	// violations are the reasons why the egress IP has not been handled
	// safely.
	violations []string
}

// haTestAgent is the egress gateway manager of a node.
type haTestAgent struct {
	cluster *haTestCluster
	name    string
	nodeIP  netip.Addr

	manager   *Manager
	lifecycle *cell.DefaultLifecycle

	policies  fakeResource[*Policy]
	nodes     fakeResource[*v2.CiliumNode]
	endpoints fakeResource[*k8sTypes.CiliumEndpoint]
	leases    fakeResource[*coordinationv1.Lease]

	// leaseEvents are the lease events which have not been delivered to the
	// agent yet.
	leaseEvents chan resource.Event[*coordinationv1.Lease]

	// partitioned is true while the agent is not able to reach the API
	// server.
	partitioned atomic.Bool

	// stuck is true while the egress IP can't be removed from the node.
	stuck atomic.Bool

	stopped  chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newHATestCluster(t *testing.T) *haTestCluster {
	return &haTestCluster{
		t:         t,
		logger:    hivetest.Logger(t, hivetest.LogLevel(slog.LevelInfo)),
		leases:    make(map[string]*coordinationv1.Lease),
		renewed:   make(map[string]time.Time),
		addresses: make(map[string]time.Time),
	}
}

// addAgent starts the agent of a node.
func (c *haTestCluster) addAgent(name, nodeIP string) *haTestAgent {
	t := c.t

	a := &haTestAgent{
		cluster:     c,
		name:        name,
		nodeIP:      netip.MustParseAddr(nodeIP),
		lifecycle:   &cell.DefaultLifecycle{},
		policies:    make(fakeResource[*Policy]),
		nodes:       make(fakeResource[*v2.CiliumNode]),
		endpoints:   make(fakeResource[*k8sTypes.CiliumEndpoint]),
		leases:      make(fakeResource[*coordinationv1.Lease]),
		leaseEvents: make(chan resource.Event[*coordinationv1.Lease], 4096),
		stopped:     make(chan struct{}),
	}

	fc, clientset := k8sFake.NewFakeClientset(c.logger)
	fc.KubernetesFakeClientset.PrependReactor("*", "leases",
		func(action k8sTesting.Action) (bool, runtime.Object, error) {
			if a.partitioned.Load() {
				return true, nil, errors.New("the API server is not reachable")
			}
			obj, err := c.handleLeaseAction(a, action)
			return true, obj, err
		})

	db := statedb.New()
	deviceTable, err := tables.NewDeviceTable(db)
	require.NoError(t, err)
	routeTable, err := tables.NewRouteTable(db)
	require.NoError(t, err)
	gatewayTable, err := egwTables.NewGatewayTable(db)
	require.NoError(t, err)

	a.manager, err = newEgressGatewayManager(Params{
		Logger:            c.logger.With(logfields.NodeName, name),
		Lifecycle:         a.lifecycle,
		Config:            Config{EgressGatewayReconciliationTriggerInterval: 500 * time.Millisecond},
		DaemonConfig:      &option.DaemonConfig{K8sNamespace: haTestNamespace},
		IdentityAllocator: identityAllocator,
		Policies:          a.policies,
		Nodes:             a.nodes,
		Endpoints:         a.endpoints,
		DB:                db,
		DeviceTable:       deviceTable,
		RouteTable:        routeTable,
		GatewayTable:      gatewayTable,
		HAConfig:          haTestConfig,
		Clientset:         clientset,
		Leases:            a.leases,
		HAAddressOps:      a,
	})
	require.NoError(t, err)

	// All the agents run in the same process: the name of the node can't be
	// taken from the global one.
	a.manager.localNodeName = name

	require.NoError(t, a.lifecycle.Start(c.logger, context.Background()))
	t.Cleanup(a.stop)

	a.wg.Go(a.deliverLeaseEvents)

	c.mu.Lock()
	c.agents = append(c.agents, a)
	for _, lease := range c.leases {
		a.leaseEvents <- resource.Event[*coordinationv1.Lease]{Kind: resource.Upsert, Object: lease.DeepCopy()}
	}
	a.leaseEvents <- resource.Event[*coordinationv1.Lease]{Kind: resource.Sync}
	c.mu.Unlock()

	a.policies.sync(t)
	a.nodes.sync(t)
	a.endpoints.sync(t)

	return a
}

// stop stops the agent the way the agent stops when its node is drained.
func (a *haTestAgent) stop() {
	a.stopOnce.Do(func() {
		assert.NoError(a.cluster.t, a.lifecycle.Stop(a.cluster.logger, context.Background()))
		close(a.stopped)
		a.wg.Wait()
	})
}

func (a *haTestAgent) isStopped() bool {
	select {
	case <-a.stopped:
		return true
	default:
		return false
	}
}

// deliverLeaseEvents passes the lease events on to the agent, in order. The
// events are held back for as long as the agent can't reach the API server.
func (a *haTestAgent) deliverLeaseEvents() {
	for {
		var event resource.Event[*coordinationv1.Lease]
		select {
		case <-a.stopped:
			return
		case event = <-a.leaseEvents:
		}

		for a.partitioned.Load() {
			select {
			case <-a.stopped:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}

		done := make(chan struct{})
		event.Done = func(error) { close(done) }
		select {
		case <-a.stopped:
			return
		case a.leases <- event:
		}
		select {
		case <-a.stopped:
			return
		case <-done:
		}
	}
}

// handleLeaseAction implements the lease API, with the optimistic concurrency
// control leader election relies on.
func (c *haTestCluster) handleLeaseAction(a *haTestAgent, action k8sTesting.Action) (runtime.Object, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The actions can't be told apart by their type: an update has all the
	// methods of a creation, for instance.
	switch action.GetVerb() {
	case "get":
		name := action.(k8sTesting.GetAction).GetName()
		lease, ok := c.leases[name]
		if !ok {
			return nil, apierrors.NewNotFound(haTestLeaseResource, name)
		}
		return lease.DeepCopy(), nil

	case "create":
		lease := action.(k8sTesting.CreateAction).GetObject().(*coordinationv1.Lease).DeepCopy()
		if _, ok := c.leases[lease.Name]; ok {
			return nil, apierrors.NewAlreadyExists(haTestLeaseResource, lease.Name)
		}
		c.storeLeaseLocked(a, lease)
		return lease.DeepCopy(), nil

	case "update":
		lease := action.(k8sTesting.UpdateAction).GetObject().(*coordinationv1.Lease).DeepCopy()
		current, ok := c.leases[lease.Name]
		if !ok {
			return nil, apierrors.NewNotFound(haTestLeaseResource, lease.Name)
		}
		if lease.ResourceVersion != current.ResourceVersion {
			return nil, apierrors.NewConflict(haTestLeaseResource, lease.Name, errors.New("the lease has been modified"))
		}
		c.storeLeaseLocked(a, lease)
		return lease.DeepCopy(), nil

	case "delete":
		action := action.(k8sTesting.DeleteAction)
		current, ok := c.leases[action.GetName()]
		if !ok {
			return nil, apierrors.NewNotFound(haTestLeaseResource, action.GetName())
		}
		if pre := action.GetDeleteOptions().Preconditions; pre != nil && pre.ResourceVersion != nil &&
			*pre.ResourceVersion != current.ResourceVersion {
			return nil, apierrors.NewConflict(haTestLeaseResource, action.GetName(), errors.New("the lease has been modified"))
		}
		c.deleteLeaseLocked(current.Name)
		return nil, nil
	}

	return nil, fmt.Errorf("unsupported action %s on leases", action.GetVerb())
}

func (c *haTestCluster) storeLeaseLocked(a *haTestAgent, lease *coordinationv1.Lease) {
	c.resourceVersion++
	lease.ResourceVersion = strconv.Itoa(c.resourceVersion)
	c.leases[lease.Name] = lease

	if holder := lease.Spec.HolderIdentity; holder != nil && *holder == a.name {
		c.renewed[a.name] = time.Now()
	}

	c.notifyLocked(resource.Event[*coordinationv1.Lease]{Kind: resource.Upsert, Object: lease.DeepCopy()})
}

func (c *haTestCluster) deleteLeaseLocked(name string) {
	lease := c.leases[name]
	delete(c.leases, name)
	c.notifyLocked(resource.Event[*coordinationv1.Lease]{Kind: resource.Delete, Object: lease.DeepCopy()})
}

func (c *haTestCluster) notifyLocked(event resource.Event[*coordinationv1.Lease]) {
	for _, a := range c.agents {
		select {
		case a.leaseEvents <- event:
		default:
			c.violations = append(c.violations, "too many lease events are waiting to be delivered to "+a.name)
		}
	}
}

// deleteLeases deletes all the leases, the way a user would.
func (c *haTestCluster) deleteLeases() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for name := range c.leases {
		c.deleteLeaseLocked(name)
	}
}

// leaseHolder returns the node which holds the lease of the gateway.
func (c *haTestCluster) leaseHolder() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, lease := range c.leases {
		if holder := lease.Spec.HolderIdentity; holder != nil && *holder != "" {
			return *holder
		}
	}
	return ""
}

// EnsureDummyDevice implements haAddressOps.
func (a *haTestAgent) EnsureDummyDevice(name string) (int, error) {
	return fakeDummyIfindex, nil
}

// ReplaceAddress implements haAddressOps. It checks that no other node may
// still have the egress IP assigned, and that the egress IP is going to be
// gone from the node before the lease it is assigned under can be acquired by
// another one.
func (a *haTestAgent) ReplaceAddress(ifIndex int, addr netip.Addr, lifetime time.Duration) error {
	c := a.cluster

	c.mu.Lock()
	defer c.mu.Unlock()

	// The kernel only takes whole seconds.
	lifetime = lifetime.Truncate(time.Second)
	if lifetime < time.Second {
		return fmt.Errorf("lifetime %s of address %s is too short", lifetime, addr)
	}

	now := time.Now()
	c.expireAddressesLocked(now)

	for other, until := range c.addresses {
		if other != a.name {
			c.violations = append(c.violations, fmt.Sprintf(
				"%s assigns the egress IP while it stays assigned to %s for another %s",
				a.name, other, until.Sub(now)))
		}
	}

	// Another node acquires the lease one lease duration after it has seen
	// the last renewal at the earliest. A scheduling delay between the
	// computation of the lifetime and this point is not an error: the margin
	// is there for it.
	const tolerance = 500 * time.Millisecond
	limit := c.renewed[a.name].Add(haTestConfig.EgressGatewayHALeaseDuration - haAddressLifetimeMargin)
	if until := now.Add(lifetime); until.After(limit.Add(tolerance)) {
		c.violations = append(c.violations, fmt.Sprintf(
			"%s assigns the egress IP for %s, which is %s longer than its lease allows",
			a.name, lifetime, until.Sub(limit)))
	}

	if _, assigned := c.addresses[a.name]; !assigned && !c.freed.IsZero() {
		c.handovers = append(c.handovers, now.Sub(c.freed))
	}
	c.addresses[a.name] = now.Add(lifetime)

	return nil
}

// DeleteAddress implements haAddressOps.
func (a *haTestAgent) DeleteAddress(ifIndex int, addr netip.Addr) error {
	c := a.cluster

	c.mu.Lock()
	defer c.mu.Unlock()

	if a.stuck.Load() {
		return errors.New("the address can't be removed")
	}

	now := time.Now()
	c.expireAddressesLocked(now)
	if _, assigned := c.addresses[a.name]; assigned {
		delete(c.addresses, a.name)
		c.freed = now
	}

	return nil
}

// expireAddressesLocked removes the egress IP from the nodes on which its
// lifetime has elapsed.
func (c *haTestCluster) expireAddressesLocked(now time.Time) {
	for name, until := range c.addresses {
		if !until.After(now) {
			delete(c.addresses, name)
			if until.After(c.freed) {
				c.freed = until
			}
		}
	}
}

// assigned returns the nodes the egress IP is assigned to.
func (c *haTestCluster) assigned() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.expireAddressesLocked(time.Now())

	names := make([]string, 0, len(c.addresses))
	for name := range c.addresses {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// lastHandover returns for how long the egress IP has not been assigned to
// any node before it has last been assigned to a node.
func (c *haTestCluster) lastHandover() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	require.NotEmpty(c.t, c.handovers)
	return c.handovers[len(c.handovers)-1]
}

// requireSafe fails the test if the egress IP has not been handled safely.
func (c *haTestCluster) requireSafe() {
	c.t.Helper()

	c.mu.Lock()
	defer c.mu.Unlock()

	require.Empty(c.t, c.violations)
}

// waitAssigned waits for the egress IP to be assigned to the given node only,
// and returns the agent of that node. An empty name stands for any node.
func (c *haTestCluster) waitAssigned(name string) *haTestAgent {
	c.t.Helper()

	var agent *haTestAgent
	require.EventuallyWithT(c.t, func(t *assert.CollectT) {
		assigned := c.assigned()
		if !assert.Len(t, assigned, 1) {
			return
		}
		if name != "" && !assert.Equal(t, name, assigned[0]) {
			return
		}
		agent = c.agent(assigned[0])
	}, haTestTimeout, 10*time.Millisecond)

	// The node which has the egress IP assigned also is the one the other
	// nodes send the traffic to.
	require.EventuallyWithT(c.t, func(t *assert.CollectT) {
		for _, a := range c.agents {
			if a.isStopped() || a.partitioned.Load() {
				continue
			}
			gatewayIP, _ := a.gateway()
			assert.Equal(t, agent.nodeIP, gatewayIP, "gateway programmed by %s", a.name)
		}
	}, haTestTimeout, 10*time.Millisecond)

	return agent
}

func (c *haTestCluster) agent(name string) *haTestAgent {
	for _, a := range c.agents {
		if a.name == name {
			return a
		}
	}
	require.FailNow(c.t, "unknown node", name)
	return nil
}

// other returns an agent other than the given one.
func (c *haTestCluster) other(agent *haTestAgent) *haTestAgent {
	for _, a := range c.agents {
		if a != agent {
			return a
		}
	}
	require.FailNow(c.t, "no other node")
	return nil
}

// gateway returns what the agent tells the datapath about the policy: the IP
// of the gateway node, and the egress IP used if this is the local node.
func (a *haTestAgent) gateway() (gatewayIP, egressIP netip.Addr) {
	a.manager.Lock()
	defer a.manager.Unlock()

	config := a.manager.policyConfigs[policyID{Name: haTestPolicyName}]
	if config == nil || len(config.gatewayConfigs) != 1 {
		return netip.Addr{}, netip.Addr{}
	}
	return config.gatewayConfigs[0].gatewayIP, config.gatewayConfigs[0].egressIP4
}

// upsertNode tells the running agents about a node.
func (c *haTestCluster) upsertNode(name, nodeIP string, labels map[string]string, agents ...*haTestAgent) {
	c.t.Helper()

	if len(agents) == 0 {
		agents = c.agents
	}
	for _, a := range agents {
		if a.isStopped() {
			continue
		}
		node := newCiliumNode(name, nodeIP, labels)
		a.nodes.process(c.t, resource.Event[*v2.CiliumNode]{Kind: resource.Upsert, Object: &node})
	}
}

// upsertPolicy tells the running agents about the policy, whose highly
// available gateway selects the nodes with the given labels.
func (c *haTestCluster) upsertPolicy(nodeLabels map[string]string) {
	c.t.Helper()

	for _, a := range c.agents {
		if a.isStopped() {
			continue
		}
		a.policies.process(c.t, resource.Event[*Policy]{
			Kind: resource.Upsert,
			Object: &v2.CiliumEgressGatewayPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: haTestPolicyName},
				Spec: v2.CiliumEgressGatewayPolicySpec{
					Selectors: []v2.EgressRule{{
						PodSelector: &slimv1.LabelSelector{
							MatchLabels: map[string]string{"app": "test"},
						},
					}},
					DestinationCIDRs: []iputil.Prefix{iputil.PrefixFrom(netip.MustParsePrefix("0.0.0.0/0"))},
					EgressGateway: &v2.EgressGateway{
						NodeSelector:     &slimv1.LabelSelector{MatchLabels: nodeLabels},
						EgressIP:         haTestEgressIP,
						HighAvailability: &v2.EgressGatewayHighAvailability{Mode: v2.EgressGatewayHAModeBGP},
					},
				},
			},
		})
	}
}

// checkGateways checks, until it is stopped, that the agents never tell the
// datapath that the policy has no gateway: the datapath of a node would then
// forward the traffic it still receives from the other nodes with its source
// address left as it is.
func (c *haTestCluster) checkGateways() (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup

	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}

			for _, a := range c.agents {
				gatewayIP, egressIP := a.gateway()
				if gatewayIP == GatewayNotFoundIPv4 {
					c.mu.Lock()
					c.violations = append(c.violations, a.name+" does not drop the traffic of the policy sent by other nodes")
					c.mu.Unlock()
					return
				}

				// A node only uses the egress IP while it is assigned.
				if egressIP.IsValid() && !egressIP.IsUnspecified() && gatewayIP != a.nodeIP {
					c.mu.Lock()
					c.violations = append(c.violations, a.name+" uses the egress IP without being the gateway")
					c.mu.Unlock()
					return
				}
			}
		}
	})

	return func() {
		close(done)
		wg.Wait()
	}
}

var (
	haTestGatewayLabels = map[string]string{"egress-gateway": "true"}

	// haTestPools are the node labels of the two gateway nodes when each of
	// them is to be selected on its own.
	haTestPools = map[string]map[string]string{
		"node1": {"egress-gateway": "true", "pool": "a"},
		"node2": {"egress-gateway": "true", "pool": "b"},
	}
)

// newHATestGatewayPair returns a cluster with two gateway nodes and the
// policy, once one of the nodes has become the active gateway.
func newHATestGatewayPair(t *testing.T) (c *haTestCluster, active *haTestAgent, standby *haTestAgent) {
	c = newHATestCluster(t)
	c.addAgent("node1", "172.18.0.3")
	c.addAgent("node2", "172.18.0.4")

	c.upsertNode("node1", "172.18.0.3", haTestPools["node1"])
	c.upsertNode("node2", "172.18.0.4", haTestPools["node2"])
	c.upsertNode("node3", "172.18.0.5", nil)
	c.upsertPolicy(haTestGatewayLabels)

	active = c.waitAssigned("")
	return c, active, c.other(active)
}

// The active node can't reach the API server anymore, and it is not able to
// remove the egress IP either: the standby node must only take over once the
// egress IP has expired on the active node.
func TestHAHandover_unreachableActiveNode(t *testing.T) {
	t.Parallel()

	c, active, standby := newHATestGatewayPair(t)
	defer c.checkGateways()()

	active.stuck.Store(true)
	active.partitioned.Store(true)

	c.waitAssigned(standby.name)
	c.requireSafe()

	// The lifetime of the egress IP ends the margin before the lease does.
	// Whole seconds get lost on the way to the kernel, and the standby node
	// does not notice right away that the lease has expired: the egress IP is
	// unassigned for longer than that in practice.
	assert.GreaterOrEqual(t, c.lastHandover(), haAddressLifetimeMargin-500*time.Millisecond)

	// The node which gave up drops the traffic it still receives: it points
	// the policy to itself, without an egress IP.
	gatewayIP, egressIP := active.gateway()
	assert.Equal(t, active.nodeIP, gatewayIP)
	assert.Equal(t, EgressIPNotFoundIPv4, egressIP)

	// The node which gave up follows once it is back.
	active.stuck.Store(false)
	active.partitioned.Store(false)
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		gatewayIP, _ := active.gateway()
		assert.Equal(t, standby.nodeIP, gatewayIP)
	}, haTestTimeout, 10*time.Millisecond)

	c.waitAssigned(standby.name)
	c.requireSafe()
}

// The agent of the active node is stopped: it removes the egress IP and
// releases the lease, for the standby node to take over right away.
func TestHAHandover_stoppedActiveNode(t *testing.T) {
	t.Parallel()

	c, active, standby := newHATestGatewayPair(t)
	defer c.checkGateways()()

	stopped := time.Now()
	active.stop()

	c.waitAssigned(standby.name)
	c.requireSafe()

	// The standby node did not have to wait for the lease to expire.
	assert.Less(t, time.Since(stopped), haTestConfig.EgressGatewayHALeaseDuration-haAddressLifetimeMargin)
}

// The agent of the active node is stopped, but it is not able to remove the
// egress IP: the lease must not be released, as the standby node would take
// over while the egress IP is still assigned.
func TestHAHandover_stoppedActiveNodeKeepsEgressIP(t *testing.T) {
	t.Parallel()

	c, active, standby := newHATestGatewayPair(t)
	defer c.checkGateways()()

	active.stuck.Store(true)
	active.stop()
	assert.Equal(t, active.name, c.leaseHolder(), "the lease has been released")

	c.waitAssigned(standby.name)
	c.requireSafe()
}

// The node selector of the gateway is changed to one which only selects the
// standby node, while the active node is busy with something else: the standby
// node becomes the active node of another lease, which does not tell anything
// about what the previous active node does.
func TestHAHandover_nodeSelectorChange(t *testing.T) {
	t.Parallel()

	c, active, standby := newHATestGatewayPair(t)
	defer c.checkGateways()()

	for range 2 {
		// The active node has just reconciled: it only gets to the change of
		// the policy once the reconciliation interval has passed.
		c.upsertNode("node3", "172.18.0.5", map[string]string{"touched": time.Now().String()}, active)

		changed := time.Now()
		c.upsertPolicy(haTestPools[standby.name])

		c.waitAssigned(standby.name)
		c.requireSafe()

		// The new active node has left the previous one the time to notice,
		// or else to lose its lease.
		assert.GreaterOrEqual(t, time.Since(changed), haTestConfig.EgressGatewayHALeaseDuration)

		active, standby = standby, active
	}
}

// The lease is deleted while the active node can't reach the API server: the
// standby node creates it again, and nothing tells it when the active node is
// going to give up the egress IP.
func TestHAHandover_deletedLease(t *testing.T) {
	t.Parallel()

	c, active, standby := newHATestGatewayPair(t)
	defer c.checkGateways()()

	active.partitioned.Store(true)
	deleted := time.Now()
	c.deleteLeases()

	c.waitAssigned(standby.name)
	c.requireSafe()
	assert.GreaterOrEqual(t, time.Since(deleted), haTestConfig.EgressGatewayHALeaseDuration)

	// The lease is deleted again while its holder is able to reach the API
	// server: the holder either creates it again, or it notices that the
	// other node did so.
	active.partitioned.Store(false)
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		gatewayIP, _ := active.gateway()
		assert.Equal(t, standby.nodeIP, gatewayIP)
	}, haTestTimeout, 10*time.Millisecond)

	for range 3 {
		c.deleteLeases()
		time.Sleep(2 * haTestConfig.EgressGatewayHARetryPeriod)
		c.requireSafe()
	}

	c.waitAssigned("")
	c.requireSafe()
}
