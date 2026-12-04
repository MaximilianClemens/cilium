// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/statedb"
	"github.com/spf13/pflag"
	"github.com/vishvananda/netlink"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/leaderelection"

	"github.com/cilium/cilium/pkg/datapath/gneigh"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/defaults"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/logging/logfields"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// EnableEgressGatewayHA is the name of the option to enable highly
	// available egress gateways.
	EnableEgressGatewayHA = "enable-egress-gateway-ha"

	// EgressGatewayHALeaseDuration is the name of the option setting the
	// duration of the leases used to elect the active egress gateway.
	EgressGatewayHALeaseDuration = "egress-gateway-ha-lease-duration"

	// EgressGatewayHARenewDeadline is the name of the option setting the
	// time after which an active egress gateway gives up, when it fails to
	// renew its lease.
	EgressGatewayHARenewDeadline = "egress-gateway-ha-renew-deadline"

	// EgressGatewayHARetryPeriod is the name of the option setting the
	// interval at which leases are acquired and renewed.
	EgressGatewayHARetryPeriod = "egress-gateway-ha-retry-period"
)

const (
	// haLeasePrefix is the prefix of the name of the leases used to elect the
	// active node of highly available egress gateways.
	haLeasePrefix = "cilium-egw-ha-"

	// haLeaseLabel is the label set on the leases used to elect the active
	// node of highly available egress gateways.
	haLeaseLabel = "egress-gateway.cilium.io/ha-lease"

	// haLeaseNameMaxLen is the maximum length of the name of a lease.
	haLeaseNameMaxLen = 63

	// haLeaseHashLen is the length of the hash suffix of the lease names.
	haLeaseHashLen = 10

	// haAddressLifetimeMargin is the amount of time by which the lifetime of
	// an egress IP assigned to the active gateway ends before its lease
	// does. It covers the time the kernel takes to remove an expired address
	// and the drift between the clocks of the candidate nodes.
	haAddressLifetimeMargin = 2 * time.Second

	// haAddressLifetimeGranularity is the granularity of the lifetime of an
	// address: the kernel only takes whole seconds, the remainder is lost.
	haAddressLifetimeGranularity = time.Second

	// haDeviceObserverInterval is the minimum interval between two checks
	// for relevant changes of the local devices and routes.
	haDeviceObserverInterval = 200 * time.Millisecond

	// haLeaseGCInterval is the minimum interval at which the leases which
	// are not used by any policy anymore are deleted.
	haLeaseGCInterval = 10 * time.Minute

	// haLeaseSyncWarningInterval is the time after which a warning is logged
	// if the leases could not be listed.
	haLeaseSyncWarningInterval = 30 * time.Second

	// haDeferReleasedRetries and haDeferExpiredRetries are the numbers of
	// retry periods by which a node which is not able to assign all the
	// egress IPs of a group defers the acquisition of a lease which has been
	// released, or has never existed, and of one which has expired.
	//
	// The other nodes try to acquire the lease at intervals of up to 2.2
	// retry periods. They notice a lease which has been released on their
	// next attempt. They may only notice on the one after the next that a
	// lease has expired, as their view of the lease is as old as their
	// previous attempt.
	haDeferReleasedRetries = 3
	haDeferExpiredRetries  = 5
)

var (
	linkOperStateUp      = netlink.LinkOperState(netlink.OperUp).String()
	linkOperStateUnknown = netlink.LinkOperState(netlink.OperUnknown).String()
)

// HAConfig is the configuration of the highly available egress gateways.
type HAConfig struct {
	// EnableEgressGatewayHA enables the support for highly available egress
	// gateways.
	EnableEgressGatewayHA bool

	// EgressGatewayHALeaseDuration is the duration of the leases used to
	// elect the active gateway. A standby node takes over once the lease of
	// the active one has not been renewed for this long.
	EgressGatewayHALeaseDuration time.Duration

	// EgressGatewayHARenewDeadline is the time after which the active
	// gateway gives up if it fails to renew its lease.
	EgressGatewayHARenewDeadline time.Duration

	// EgressGatewayHARetryPeriod is the interval at which the candidates try
	// to acquire or renew the lease.
	EgressGatewayHARetryPeriod time.Duration
}

var defaultHAConfig = HAConfig{
	EnableEgressGatewayHA:        false,
	EgressGatewayHALeaseDuration: 15 * time.Second,
	EgressGatewayHARenewDeadline: 10 * time.Second,
	EgressGatewayHARetryPeriod:   2 * time.Second,
}

func (def HAConfig) Flags(flags *pflag.FlagSet) {
	flags.Bool(EnableEgressGatewayHA, def.EnableEgressGatewayHA,
		"Enable highly available egress gateways, which elect their active node and assign the egress IP to it")
	flags.Duration(EgressGatewayHALeaseDuration, def.EgressGatewayHALeaseDuration,
		"Duration of the leases used to elect the active node of highly available egress gateways")
	flags.Duration(EgressGatewayHARenewDeadline, def.EgressGatewayHARenewDeadline,
		"Time after which the active node of a highly available egress gateway gives up if it fails to renew its lease")
	flags.Duration(EgressGatewayHARetryPeriod, def.EgressGatewayHARetryPeriod,
		"Interval at which the nodes try to acquire or renew the lease of a highly available egress gateway")
}

// validate checks that the timings are usable for leader election and leave
// enough time to remove the egress IPs before another node can take over.
func (c HAConfig) validate() error {
	if c.EgressGatewayHARetryPeriod < 100*time.Millisecond {
		return fmt.Errorf("--%s must be at least 100ms", EgressGatewayHARetryPeriod)
	}

	if c.EgressGatewayHALeaseDuration < time.Second || c.EgressGatewayHALeaseDuration%time.Second != 0 {
		return fmt.Errorf("--%s must be a whole number of seconds and at least 1s", EgressGatewayHALeaseDuration)
	}

	if c.EgressGatewayHARenewDeadline <= time.Duration(leaderelection.JitterFactor*float64(c.EgressGatewayHARetryPeriod)) {
		return fmt.Errorf("--%s must be greater than --%s multiplied by %.1f",
			EgressGatewayHARenewDeadline, EgressGatewayHARetryPeriod, leaderelection.JitterFactor)
	}

	// An active gateway gives up at most one retry period plus the renew
	// deadline after its last successful renewal. At that point the egress
	// IPs must still be valid, as they are otherwise removed by the kernel
	// while the node still considers itself active. The lifetime of the
	// egress IPs ends the margin before the lease does, and up to its
	// granularity earlier.
	reserved := haAddressLifetimeMargin + haAddressLifetimeGranularity
	minLeaseDuration := c.EgressGatewayHARenewDeadline + c.EgressGatewayHARetryPeriod + reserved
	if c.EgressGatewayHALeaseDuration < minLeaseDuration {
		return fmt.Errorf("--%s must be at least the sum of --%s, --%s and %s (%s)",
			EgressGatewayHALeaseDuration, EgressGatewayHARenewDeadline, EgressGatewayHARetryPeriod,
			reserved, minLeaseDuration)
	}

	return nil
}

// haGatewayConfig is the high availability configuration of a gateway of a
// policy.
type haGatewayConfig struct {
	// mode is how the egress IP is assigned and announced.
	mode v2.EgressGatewayHAMode

	// iface is the name of the interface the egress IP has to be assigned
	// to. It is optional and only used in L2 mode.
	iface string

	// group is the canonical form of the node selector of the gateway. All
	// the gateways with the same group elect their active node together.
	group string
}

// parseHAGatewayConfig validates and converts the high availability
// configuration of a gateway. It returns nil if the gateway is not highly
// available.
func parseHAGatewayConfig(egressGateway *v2.EgressGateway) (*haGatewayConfig, error) {
	ha := egressGateway.HighAvailability
	if ha == nil {
		return nil, nil
	}

	if egressGateway.Interface != "" {
		return nil, fmt.Errorf("highly available gateways can't specify an interface, use highAvailability.interface instead")
	}

	if egressGateway.EgressIP == "" {
		return nil, fmt.Errorf("highly available gateways must specify an egress IP")
	}

	switch ha.Mode {
	case v2.EgressGatewayHAModeL2:
	case v2.EgressGatewayHAModeBGP:
		if ha.Interface != "" {
			return nil, fmt.Errorf("highAvailability.interface can only be set in %s mode", v2.EgressGatewayHAModeL2)
		}
	default:
		return nil, fmt.Errorf("unknown high availability mode %q", ha.Mode)
	}

	return &haGatewayConfig{
		mode:  ha.Mode,
		iface: ha.Interface,
		group: haGroupKey(egressGateway.NodeSelector),
	}, nil
}

// haGroupKey returns the canonical form of a node selector. Two selectors
// which only differ in the order of their requirements, or in the use of
// matchLabels in place of an equivalent expression, have the same key.
func haGroupKey(selector *slimv1.LabelSelector) string {
	if selector == nil {
		return ""
	}

	requirements := make([]string, 0, len(selector.MatchLabels)+len(selector.MatchExpressions))
	for key, value := range selector.MatchLabels {
		requirements = append(requirements, fmt.Sprintf("%s %s (%s)", key, slimv1.LabelSelectorOpIn, value))
	}
	for _, expr := range selector.MatchExpressions {
		values := slices.Clone(expr.Values)
		slices.Sort(values)
		values = slices.Compact(values)
		requirements = append(requirements, fmt.Sprintf("%s %s (%s)", expr.Key, expr.Operator, strings.Join(values, ",")))
	}

	slices.Sort(requirements)
	return strings.Join(slices.Compact(requirements), ";")
}

// haLeaseName returns the name of the lease used to elect the active node of
// the given group. The name starts with a readable form of the node selector
// and ends with a hash of it.
func haLeaseName(group string) string {
	sum := sha256.Sum256([]byte(group))
	hash := hex.EncodeToString(sum[:])[:haLeaseHashLen]

	var readable strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(group) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			readable.WriteRune(r)
			lastDash = false
		case !lastDash:
			readable.WriteByte('-')
			lastDash = true
		}
	}

	name := readable.String()
	if maxLen := haLeaseNameMaxLen - len(haLeasePrefix) - haLeaseHashLen - 1; len(name) > maxLen {
		name = name[:maxLen]
	}
	name = strings.Trim(name, "-")
	if name == "" {
		name = "all"
	}

	return haLeasePrefix + name + "-" + hash
}

// haEntryKey identifies a highly available gateway of a policy.
type haEntryKey struct {
	policy policyID
	index  int
}

// haEntry is the state of a highly available gateway of a policy.
type haEntry struct {
	key   haEntryKey
	group *haGroup

	egressIP netip.Addr
	mode     v2.EgressGatewayHAMode
	iface    string

	// conflict is set when the entry can't be served because its egress IP
	// is used by another group.
	conflict string

	// overridden is true if the settings of the entry are not used, because
	// they differ from the ones of an older policy sharing the egress IP.
	overridden bool
}

// haAddress is an egress IP of a group, together with the way it has to be
// assigned on the active node.
type haAddress struct {
	addr  netip.Addr
	mode  v2.EgressGatewayHAMode
	iface string

	// owner is the gateway that defines how the address is assigned.
	owner haEntryKey

	// ifName and ifIndex identify the device of the local node the address
	// is assigned to when the local node is active.
	ifName  string
	ifIndex int

	// ifErr is the reason why the address can't be assigned on the local
	// node.
	ifErr string

	// ifFailed is true if the device the address has to be assigned to is
	// known, but can't be used. The local node then stays out of the
	// election, see resolveCandidacyLocked.
	ifFailed bool

	// bindErr is the error of the last attempt to assign the address.
	bindErr string
}

// haAssignableKey identifies an egress IP together with the way it is
// assigned.
type haAssignableKey struct {
	addr  netip.Addr
	mode  v2.EgressGatewayHAMode
	iface string
}

// haAddressOwner is the group an egress IP belongs to.
type haAddressOwner struct {
	// group is the key of the group the egress IP belongs to, or has last
	// belonged to.
	group string

	// moved is the point in time at which the egress IP has left the group
	// it has previously belonged to. It is the zero value if the egress IP
	// has not been seen in another group.
	moved time.Time

	// unused is the point in time since which the egress IP does not belong
	// to any group. It is the zero value if it does.
	unused time.Time
}

// haActiveGateway is the node currently acting as gateway for a group.
type haActiveGateway struct {
	nodeName  string
	gatewayIP netip.Addr
	local     bool
}

// haGroup is a set of highly available gateways sharing the same node
// selector. A single node is active for all of them.
type haGroup struct {
	key       string
	leaseName string
	selector  *policyTypes.LabelSelector

	entries []*haEntry
	addrs   map[netip.Addr]*haAddress

	// selected is true if the local node matches the node selector.
	selected bool

	// candidate is true if the local node is able to act as gateway.
	candidate bool

	// degraded is true if the local node is a candidate which is not able to
	// assign all the egress IPs of the group. It defers to the nodes which
	// are, see haLeaseLock.
	degraded bool

	// lost is true if the local node has been able to assign an egress IP of
	// the group which it is not able to assign anymore. It gives up the
	// group for a node which is able to take over all the egress IPs.
	lost bool

	// status describes why the local node is not a candidate, or why no
	// gateway is active.
	status string

	active haActiveGateway
}

// haLease is the state of a lease as observed through the API server.
type haLease struct {
	holder          string
	resourceVersion string
}

// haDeletedLease is a lease which has been deleted while it was held.
type haDeletedLease struct {
	holder string
	at     time.Time
}

// haManager implements highly available egress gateways. The nodes selected
// by a gateway elect an active node using a lease. The active node assigns
// the egress IPs to one of its devices and announces them.
//
// All fields are protected by the mutex of the Manager, unless noted
// otherwise.
type haManager struct {
	logger  *slog.Logger
	manager *Manager
	config  HAConfig

	// addressLifetimeMargin is haAddressLifetimeMargin, unless overridden by
	// tests.
	addressLifetimeMargin time.Duration

	namespace   string
	clientset   k8sClient.Clientset
	leaseEvents resource.Resource[*coordinationv1.Lease]
	routeTable  statedb.Table[*tables.Route]
	addressOps  haAddressOps
	announcer   gneigh.Sender

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// stopped is set once the manager is shutting down. No election is
	// started from then on.
	stopped bool

	// leases is the last observed state of the election leases.
	leases map[string]haLease

	// deletedLeases are the leases which have been deleted while they were
	// held, for as long as their holder may not have noticed.
	deletedLeases map[string]haDeletedLease

	// groups and entries are the desired state computed from the policies.
	groups  map[string]*haGroup
	entries map[haEntryKey]*haEntry

	// electors are the running elections, indexed by lease name.
	electors map[string]*haElector

	// draining tracks the elections which were stopped but have not released
	// their lease yet, indexed by lease name.
	draining map[string]<-chan struct{}

	// bindings are the egress IPs assigned to the local node.
	bindings map[netip.Addr]*haBinding

	// owners tracks the group of each egress IP, in order to notice the
	// egress IPs moving from one group to another.
	owners map[netip.Addr]haAddressOwner

	// assignable are the egress IPs the local node has been able to assign
	// as of the last reconciliation, in order to notice the ones it is not
	// able to assign anymore.
	assignable map[haAssignableKey]struct{}

	// unremoved are the points in time until which an egress IP that could
	// not be removed from the local node may stay assigned, indexed by the
	// name of the lease it has been assigned under.
	unremoved map[string]time.Time

	// bindErrs are the last logged reasons why the egress IPs could not be
	// assigned.
	bindErrs map[netip.Addr]string

	// staleLeases are the leases which were held but not used by any gateway
	// when the leases have last been collected, with their resource version.
	staleLeases map[string]string

	// bgpDeviceErr is the reason why the device holding the egress IPs in
	// BGP mode could not be set up by the last attempt, if any.
	bgpDeviceErr string
}

func newHAManager(p Params, manager *Manager) (*haManager, error) {
	if !p.HAConfig.EnableEgressGatewayHA {
		return nil, nil
	}

	if err := p.HAConfig.validate(); err != nil {
		return nil, err
	}

	if p.Clientset == nil || !p.Clientset.IsEnabled() || p.Leases == nil {
		return nil, fmt.Errorf("--%s requires Kubernetes to be enabled", EnableEgressGatewayHA)
	}

	if p.RouteTable == nil {
		return nil, errors.New("highly available egress gateways require the routes table")
	}

	addressOps := p.HAAddressOps
	if addressOps == nil {
		addressOps = &netlinkAddressOps{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &haManager{
		logger:                p.Logger,
		manager:               manager,
		config:                p.HAConfig,
		addressLifetimeMargin: haAddressLifetimeMargin,
		namespace:             p.DaemonConfig.K8sNamespace,
		clientset:             p.Clientset,
		leaseEvents:           p.Leases,
		routeTable:            p.RouteTable,
		addressOps:            addressOps,
		announcer:             p.GNeighSender,
		ctx:                   ctx,
		cancel:                cancel,
		leases:                make(map[string]haLease),
		deletedLeases:         make(map[string]haDeletedLease),
		groups:                make(map[string]*haGroup),
		entries:               make(map[haEntryKey]*haEntry),
		electors:              make(map[string]*haElector),
		draining:              make(map[string]<-chan struct{}),
		bindings:              make(map[netip.Addr]*haBinding),
		owners:                make(map[netip.Addr]haAddressOwner),
		assignable:            make(map[haAssignableKey]struct{}),
		unremoved:             make(map[string]time.Time),
		bindErrs:              make(map[netip.Addr]string),
	}, nil
}

// start runs the background tasks.
func (ha *haManager) start() {
	ha.wg.Go(func() {
		ha.observeDevices(ha.ctx)
	})
	ha.wg.Go(func() {
		ha.collectLeases(ha.ctx)
	})
}

// shutdown gives up all the gateways the local node is active for, releases
// the leases and stops the background tasks.
func (ha *haManager) shutdown() {
	m := ha.manager

	m.Lock()
	ha.stopped = true
	wasActive := false
	for _, e := range ha.electors {
		wasActive = wasActive || e.leading
		ha.stopElectorLocked(e)
	}
	if wasActive && m.allCachesSynced {
		// Stop using the egress IPs before the leases are released, as
		// another node is going to take them over right after.
		m.setEventBitmap(eventUpdateHA)
		m.reconcileLocked()
	} else {
		ha.syncBindingsLocked()
	}
	m.Unlock()

	ha.cancel()
	ha.wg.Wait()
}

// handleLeaseEvent keeps track of the holders of the election leases.
func (ha *haManager) handleLeaseEvent(event resource.Event[*coordinationv1.Lease]) {
	lease := event.Object
	if lease == nil || !strings.HasPrefix(lease.Name, haLeasePrefix) || lease.Namespace != ha.namespace {
		return
	}

	m := ha.manager
	m.Lock()
	defer m.Unlock()

	old, known := ha.leases[lease.Name]
	switch event.Kind {
	case resource.Upsert:
		cur := haLease{resourceVersion: lease.ResourceVersion}
		if lease.Spec.HolderIdentity != nil {
			cur.holder = *lease.Spec.HolderIdentity
		}
		ha.leases[lease.Name] = cur
		if known && old.holder == cur.holder {
			return
		}
	case resource.Delete:
		delete(ha.leases, lease.Name)
		if !known || old.holder == "" {
			return
		}
		// A lease is released before it is deleted. This one has been
		// deleted under its holder, see onLeaseWritten.
		ha.deletedLeases[lease.Name] = haDeletedLease{holder: old.holder, at: time.Now()}
	default:
		return
	}

	m.setEventBitmap(eventUpdateHA)
	m.reconciliationTrigger.TriggerWithReason("egress gateway lease updated")
}

// observeDevices triggers a reconciliation when a change of the local devices
// or routes affects the way egress IPs are assigned.
func (ha *haManager) observeDevices(ctx context.Context) {
	m := ha.manager

	for {
		txn := m.db.ReadTxn()
		_, devicesWatch := m.deviceTable.AllWatch(txn)
		_, routesWatch := ha.routeTable.AllWatch(txn)

		m.Lock()
		if m.allCachesSynced && ha.interfacesChangedLocked(txn) {
			m.setEventBitmap(eventUpdateHA)
			m.reconciliationTrigger.TriggerWithReason("egress gateway devices updated")
		}
		m.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-devicesWatch:
		case <-routesWatch:
		}

		// Devices and routes are often updated in bursts.
		select {
		case <-ctx.Done():
			return
		case <-time.After(haDeviceObserverInterval):
		}
	}
}

// collectLeases periodically deletes the leases which do not belong to any
// gateway anymore.
func (ha *haManager) collectLeases(ctx context.Context) {
	// A lease which has not been renewed between two runs has expired.
	interval := max(haLeaseGCInterval, 2*ha.config.EgressGatewayHALeaseDuration)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		ha.deleteUnusedLeases(ctx)
	}
}

func (ha *haManager) deleteUnusedLeases(ctx context.Context) {
	m := ha.manager

	m.Lock()
	if !m.allCachesSynced {
		m.Unlock()
		return
	}
	used := make(map[string]struct{}, len(ha.groups))
	for _, g := range ha.groups {
		used[g.leaseName] = struct{}{}
	}
	unused := make(map[string]haLease)
	stale := make(map[string]string)
	for name, lease := range ha.leases {
		if _, ok := used[name]; ok {
			continue
		}

		// A lease which has not been released is left behind by a node which
		// is gone, or which did not get to release it. It is only deleted
		// once it is known to have expired: it has not been renewed since the
		// previous run.
		if lease.holder != "" && ha.staleLeases[name] != lease.resourceVersion {
			stale[name] = lease.resourceVersion
			continue
		}

		unused[name] = lease
	}
	ha.staleLeases = stale
	m.Unlock()

	for name, lease := range unused {
		// The precondition makes sure that the lease is not deleted if it
		// has been acquired or renewed in the meantime.
		err := ha.clientset.CoordinationV1().Leases(ha.namespace).Delete(ctx, name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{ResourceVersion: &lease.resourceVersion},
		})
		if err != nil {
			ha.logger.Debug("Failed to delete unused egress gateway lease",
				logfields.Error, err,
				logfields.Name, name,
			)
		}
	}
}

// localNodeLocked returns the local node as seen through the CiliumNode
// resource, or nil if it is not known yet.
func (m *Manager) localNodeLocked() *nodeTypes.Node {
	name := m.localNodeName
	if name == "" {
		name = nodeTypes.GetName()
	}
	return m.nodeByNameLocked(name)
}

// nodeByNameLocked returns the node with the given name, or nil if there is
// no such node.
func (m *Manager) nodeByNameLocked(name string) *nodeTypes.Node {
	i, found := slices.BinarySearchFunc(m.nodes, name, func(n nodeTypes.Node, name string) int {
		return cmp.Compare(n.Name, name)
	})
	if !found {
		return nil
	}
	return &m.nodes[i]
}

// reconcileLocked recomputes the state of the highly available gateways from
// the policies, the nodes, the leases and the devices of the local node. It
// starts and stops the elections the local node takes part in, and assigns
// the egress IPs of the gateways the local node is active for.
func (ha *haManager) reconcileLocked() {
	m := ha.manager
	txn := m.db.ReadTxn()
	localNode := m.localNodeLocked()

	// The device holding the egress IPs in BGP mode is shared by all the
	// groups: it is set up at most once per reconciliation.
	bgpDevice := sync.OnceValues(ha.ensureBGPDeviceLocked)

	ha.buildGroupsLocked()
	for _, g := range ha.groups {
		g.selected = localNode != nil && nodeMatches(g.selector, localNode)
		if g.selected {
			ha.resolveInterfacesLocked(txn, g, bgpDevice)
		}
		ha.resolveCandidacyLocked(g, localNode)
	}
	ha.trackAssignableLocked()

	for name, deleted := range ha.deletedLeases {
		if time.Since(deleted.at) >= ha.config.EgressGatewayHALeaseDuration {
			delete(ha.deletedLeases, name)
		}
	}

	ha.reconcileElectorsLocked()
	ha.syncBindingsLocked()

	for _, g := range ha.groups {
		ha.resolveActiveLocked(g, localNode)
	}
}

// buildGroupsLocked computes the groups of highly available gateways from the
// policies.
func (ha *haManager) buildGroupsLocked() {
	m := ha.manager

	groups := make(map[string]*haGroup)
	entries := make(map[haEntryKey]*haEntry)

	// The policies are visited from the oldest to the newest one, in the same
	// order on all the nodes, so that all of them agree on how conflicts are
	// resolved.
	ids := slices.SortedFunc(maps.Keys(m.policyConfigs), func(a, b policyID) int {
		return cmp.Or(
			m.policyConfigs[a].creationTimestamp.Compare(m.policyConfigs[b].creationTimestamp),
			cmp.Compare(a.String(), b.String()),
		)
	})

	// An egress IP can only be assigned to a single node, hence it can only
	// belong to a single group: the one of the oldest policy using it. A
	// policy which is added later does not take the egress IP away from the
	// gateways already using it.
	owners := make(map[netip.Addr]*haGroup)
	for _, id := range ids {
		config := m.policyConfigs[id]
		for i := range config.policyGwConfigs {
			gc := &config.policyGwConfigs[i]
			if gc.ha == nil {
				continue
			}

			g := groups[gc.ha.group]
			if g == nil {
				g = &haGroup{
					key:       gc.ha.group,
					leaseName: haLeaseName(gc.ha.group),
					selector:  gc.nodeSelector,
					addrs:     make(map[netip.Addr]*haAddress),
				}
				groups[g.key] = g
			}

			e := &haEntry{
				key:      haEntryKey{policy: id, index: i},
				group:    g,
				egressIP: gc.egressIP,
				mode:     gc.ha.mode,
				iface:    gc.ha.iface,
			}
			g.entries = append(g.entries, e)
			entries[e.key] = e

			// The state of the entry as of the previous reconciliation, in
			// order to only log what has changed.
			prev := ha.entries[e.key]

			owner, ok := owners[e.egressIP]
			if !ok {
				owners[e.egressIP] = g
				g.addrs[e.egressIP] = &haAddress{
					addr:  e.egressIP,
					mode:  e.mode,
					iface: e.iface,
					owner: e.key,
				}
				continue
			}

			addr := owner.addrs[e.egressIP]
			if owner != g {
				e.conflict = fmt.Sprintf("egress IP %s is already used by policy %s with a different node selector",
					e.egressIP, addr.owner.policy.Name)
				if prev == nil || prev.conflict != e.conflict {
					ha.logger.Warn("Ignoring highly available egress gateway: "+
						"its egress IP is used by an older policy with a different node selector",
						logfields.CiliumEgressGatewayPolicyName, e.key.policy.Name,
						logfields.EgressIP, e.egressIP,
						logfields.Reason, e.conflict,
					)
				}
				continue
			}

			if addr.mode != e.mode || addr.iface != e.iface {
				e.overridden = true
				if prev == nil || !prev.overridden {
					ha.logger.Warn("Highly available egress gateways sharing an egress IP have different settings, "+
						"the ones of the oldest policy are used",
						logfields.CiliumEgressGatewayPolicyName, e.key.policy.Name,
						logfields.EgressIP, e.egressIP,
						logfields.Mode, addr.mode,
						logfields.Interface, addr.iface,
					)
				}
			}
		}
	}

	ha.trackOwnersLocked(owners)

	ha.groups = groups
	ha.entries = entries
}

// trackOwnersLocked keeps track of the group each egress IP belongs to.
//
// The lease of a group only keeps the nodes of that group from using its
// egress IPs at the same time. An egress IP which moves to another group, for
// instance because the node selector of its gateway has been changed, is not
// protected by the lease of its new group against the active node of its old
// one. That node may not have noticed the change yet, and it may not be able
// to: all that is known is that it stops using the egress IP once its own
// lease has expired. See bindNotBeforeLocked.
func (ha *haManager) trackOwnersLocked(owners map[netip.Addr]*haGroup) {
	now := time.Now()

	for ip, g := range owners {
		owner, known := ha.owners[ip]
		switch {
		case !known:
			// Nothing is known about the past of an egress IP which is seen
			// for the first time, in particular when the agent starts.
			owner = haAddressOwner{group: g.key}
		case owner.group != g.key:
			moved := now
			if !owner.unused.IsZero() {
				moved = owner.unused
			}
			owner = haAddressOwner{group: g.key, moved: moved}
		default:
			owner.unused = time.Time{}
		}
		ha.owners[ip] = owner
	}

	for ip, owner := range ha.owners {
		if _, used := owners[ip]; used {
			continue
		}

		switch {
		case owner.unused.IsZero():
			owner.unused = now
			ha.owners[ip] = owner
		case now.Sub(owner.unused) >= ha.config.EgressGatewayHALeaseDuration:
			// The node which has last used the egress IP has given it up by
			// now.
			delete(ha.owners, ip)
		}
	}
}

// bindNotBeforeLocked returns the point in time before which an egress IP
// must not be assigned to the local node, as another node may still be using
// it without holding the lease of the group. It is the zero value if the
// lease is all it takes.
func (ha *haManager) bindNotBeforeLocked(ip netip.Addr, e *haElector) time.Time {
	notBefore := e.bindNotBefore

	if owner := ha.owners[ip]; !owner.moved.IsZero() {
		// The lease of the previous group has last been renewed before the
		// egress IP has left that group, as far as its active node knows.
		if t := owner.moved.Add(ha.config.EgressGatewayHALeaseDuration); t.After(notBefore) {
			notBefore = t
		}
	}

	return notBefore
}

// resolveInterfacesLocked finds the devices of the local node the egress IPs
// of the group have to be assigned to. bgpDevice returns the device used in
// BGP mode.
func (ha *haManager) resolveInterfacesLocked(txn statedb.ReadTxn, g *haGroup, bgpDevice func() (int, string)) {
	for _, addr := range g.addrs {
		switch addr.mode {
		case v2.EgressGatewayHAModeL2:
			addr.ifName, addr.ifIndex, addr.ifErr = ha.resolveL2Interface(txn, addr.addr, addr.iface)
			// The device is known, but it is down.
			addr.ifFailed = addr.ifErr != "" && addr.ifIndex != 0
		case v2.EgressGatewayHAModeBGP:
			addr.ifName = defaults.EgressGatewayHADevice
			addr.ifIndex, addr.ifErr = bgpDevice()
			addr.ifFailed = addr.ifErr != ""
		}
	}
}

// ensureBGPDeviceLocked sets up the device the egress IPs are assigned to in
// BGP mode. It returns the index of the device, or the reason why the device
// can't be used. A node which is not able to set up the device must not act
// as gateway: it would hold the lease without ever serving the egress IPs.
func (ha *haManager) ensureBGPDeviceLocked() (int, string) {
	name := defaults.EgressGatewayHADevice

	ifIndex, err := ha.addressOps.EnsureDummyDevice(name)
	if err != nil {
		// The next reconciliation tries again: only log the error once.
		reason := err.Error()
		if reason != ha.bgpDeviceErr {
			ha.logger.Error("Failed to set up the device holding the egress IPs of highly available egress gateways, "+
				"the local node can't act as gateway in BGP mode",
				logfields.Error, err,
				logfields.Device, name,
			)
		}
		ha.bgpDeviceErr = reason
		return 0, reason
	}

	ha.bgpDeviceErr = ""
	return ifIndex, ""
}

// resolveL2Interface returns the device an egress IP has to be assigned to in
// L2 mode. The returned string describes why the device can't be used, it is
// empty otherwise.
func (ha *haManager) resolveL2Interface(txn statedb.ReadTxn, ip netip.Addr, iface string) (string, int, string) {
	var dev *tables.Device
	if iface != "" {
		var found bool
		dev, _, found = ha.manager.deviceTable.Get(txn, tables.DeviceByName(iface))
		if !found {
			return "", 0, fmt.Sprintf("interface %s not found", iface)
		}
	} else {
		dev = ha.findOnLinkDevice(txn, ip)
		if dev == nil {
			return "", 0, fmt.Sprintf("no interface connected to the network of %s found, set highAvailability.interface", ip)
		}
	}

	if dev.Flags&net.FlagUp == 0 || (dev.OperStatus != linkOperStateUp && dev.OperStatus != linkOperStateUnknown) {
		return dev.Name, dev.Index, fmt.Sprintf("interface %s is down", dev.Name)
	}

	return dev.Name, dev.Index, ""
}

// findOnLinkDevice returns the device through which the given IP is directly
// reachable according to the main routing table: the device of the most
// specific route without a gateway which covers the IP.
//
// Routes with a gateway are not considered, not even the default route as a
// last resort: neighbors can't be told about an address of a network behind a
// router. In particular, the egress IP must not move to another device when
// the device connected to its network loses its routes, for instance because
// it has been brought down. The local node has to leave the gateway to
// another node instead.
func (ha *haManager) findOnLinkDevice(txn statedb.ReadTxn, ip netip.Addr) *tables.Device {
	var (
		best    *tables.Route
		bestDev *tables.Device
	)

	better := func(r, best *tables.Route) bool {
		switch {
		case best == nil:
			return true
		case r.Dst.Bits() != best.Dst.Bits():
			return r.Dst.Bits() > best.Dst.Bits()
		case r.Priority != best.Priority:
			return r.Priority < best.Priority
		default:
			return r.LinkIndex < best.LinkIndex
		}
	}

	for r := range ha.routeTable.Prefix(txn, tables.RouteByID(tables.RouteID{Table: tables.RT_TABLE_MAIN})) {
		// A route without a gateway: the destinations are neighbors on the
		// network the device is connected to.
		if r.LinkIndex == 0 || r.Type != tables.RTN_UNICAST || r.Gw.IsValid() || !r.Dst.IsValid() ||
			r.Dst.Addr().Is4() != ip.Is4() || !r.Dst.Contains(ip) {
			continue
		}

		dev, _, found := ha.manager.deviceTable.Get(txn, tables.DeviceByIndex(r.LinkIndex))
		if !found || dev.Name == defaults.EgressGatewayHADevice {
			continue
		}

		if better(r, best) {
			best, bestDev = r, dev
		}
	}

	return bestDev
}

// interfacesChangedLocked returns true if the devices the egress IPs have to
// be assigned to are not the ones found by the last reconciliation anymore.
func (ha *haManager) interfacesChangedLocked(txn statedb.ReadTxn) bool {
	for _, g := range ha.groups {
		if !g.selected {
			continue
		}
		for _, addr := range g.addrs {
			// The device used in BGP mode is set up by the agent itself, on
			// every reconciliation.
			if addr.mode != v2.EgressGatewayHAModeL2 {
				continue
			}

			ifName, ifIndex, ifErr := ha.resolveL2Interface(txn, addr.addr, addr.iface)
			if ifName != addr.ifName || ifIndex != addr.ifIndex || ifErr != addr.ifErr {
				return true
			}
		}
	}

	return false
}

// resolveCandidacyLocked determines if the local node is able to act as
// gateway for the group.
func (ha *haManager) resolveCandidacyLocked(g *haGroup, localNode *nodeTypes.Node) {
	g.candidate = false
	g.degraded = false
	g.status = ""

	if !g.selected {
		return
	}

	if !localNode.GetNodeIP(false).IsValid() {
		g.status = "the local node has no IPv4 address"
		return
	}

	// All the egress IPs of a group are served by the same node. A node
	// whose device for one of them is down, or which is not able to set up
	// the device used in BGP mode, stays out of the election: the group is
	// left to a node which is able to serve all the egress IPs.
	//
	// An egress IP the local node has no device for is another matter: this
	// may well be the case on all the nodes, for instance because the egress
	// IP does not belong to any of the networks the nodes are connected to.
	// Such an egress IP is not served, but it must not take down the other
	// gateways of the group. The local node hence only stays out of the
	// election if it is not able to assign any of the egress IPs. Otherwise
	// it is degraded: it leaves the group to the nodes which are able to
	// assign all the egress IPs, if there are any. See haLeaseLock and
	// trackAssignableLocked.
	var assignable int
	var unassignable string
	for _, ip := range slices.SortedFunc(maps.Keys(g.addrs), netip.Addr.Compare) {
		switch addr := g.addrs[ip]; {
		case addr.ifErr == "":
			assignable++
		case addr.ifFailed:
			g.status = addr.ifErr
			return
		case unassignable == "":
			unassignable = addr.ifErr
		}
	}

	if assignable == 0 {
		g.status = unassignable
		return
	}

	g.candidate = true
	g.degraded = assignable < len(g.addrs)
}

// trackAssignableLocked notices the egress IPs which the local node has been
// able to assign, and which it is not able to assign anymore: their device is
// gone, for instance, or the local node has lost its route to their network.
//
// A node which can't assign an egress IP it never could assign keeps the
// gateways it is active for, as this may well be the case on all the nodes. A
// node which loses an egress IP gives up its group, as another node may still
// be able to assign all of them: reconcileElectorsLocked starts the election
// over, and the local node defers to the other nodes from then on.
func (ha *haManager) trackAssignableLocked() {
	assignable := make(map[haAssignableKey]struct{})

	for _, g := range ha.groups {
		g.lost = false
		if !g.selected {
			continue
		}

		for _, ip := range slices.SortedFunc(maps.Keys(g.addrs), netip.Addr.Compare) {
			addr := g.addrs[ip]
			key := haAssignableKey{addr: addr.addr, mode: addr.mode, iface: addr.iface}
			if addr.ifErr == "" {
				assignable[key] = struct{}{}
				continue
			}

			if _, ok := ha.assignable[key]; !ok {
				continue
			}

			g.lost = true
			ha.logger.Warn("Local node is not able to assign the egress IP of a highly available egress gateway anymore",
				logfields.EgressIP, addr.addr,
				logfields.Reason, addr.ifErr,
				logfields.Name, g.leaseName,
			)
		}
	}

	ha.assignable = assignable
}

// reconcileElectorsLocked starts the elections the local node is a candidate
// of, and stops all the other ones.
func (ha *haManager) reconcileElectorsLocked() {
	wanted := make(map[string]*haGroup, len(ha.groups))
	for _, g := range ha.groups {
		if g.candidate {
			wanted[g.leaseName] = g
		}
	}

	for leaseName, e := range ha.electors {
		g, ok := wanted[leaseName]
		switch {
		case !ok:
			ha.logger.Info("Local node is not a candidate for highly available egress gateway anymore",
				logfields.Name, leaseName,
			)
			ha.stopElectorLocked(e)
		case g.lost:
			// The election is started over: the lease is released if the
			// local node holds it, and the local node only acquires it again
			// if no other node does.
			ha.logger.Info("Local node leaves highly available egress gateway to the nodes "+
				"which are able to assign all its egress IPs",
				logfields.Name, leaseName,
			)
			ha.stopElectorLocked(e)
		}
	}

	if ha.stopped {
		return
	}

	for leaseName, g := range wanted {
		if _, ok := ha.electors[leaseName]; !ok {
			ha.logger.Info("Local node is a candidate for highly available egress gateway",
				logfields.Name, leaseName,
				logfields.Selector, g.key,
			)
			ha.startElectorLocked(g)
		}
	}
}

// resolveActiveLocked determines the node acting as gateway for the group.
func (ha *haManager) resolveActiveLocked(g *haGroup, localNode *nodeTypes.Node) {
	g.active = haActiveGateway{}

	if e := ha.electors[g.leaseName]; e != nil && e.leading && localNode != nil {
		g.active = haActiveGateway{
			nodeName:  localNode.Name,
			gatewayIP: localNode.GetNodeIP(false),
			local:     true,
		}
		return
	}

	holder := ha.leases[g.leaseName].holder
	switch {
	case holder == "":
		if g.status == "" {
			g.status = "no active gateway"
		}
		return
	case localNode != nil && holder == localNode.Name:
		// The lease is held by the local node, but the local node is not
		// active: either it has just acquired or lost the lease, or it holds
		// the lease from a previous run of the agent. In both cases the
		// egress IPs are not assigned.
		if g.status == "" {
			g.status = "no active gateway"
		}
		return
	}

	node := ha.manager.nodeByNameLocked(holder)
	if node == nil || !nodeMatches(g.selector, node) || !node.GetNodeIP(false).IsValid() {
		if g.status == "" {
			g.status = fmt.Sprintf("lease holder %s is not a gateway node", holder)
		}
		return
	}

	g.active = haActiveGateway{
		nodeName:  node.Name,
		gatewayIP: node.GetNodeIP(false),
	}
}

// gatewayState returns the state of a highly available gateway to be exposed
// through the egress gateways table.
func (ha *haManager) gatewayStateLocked(key haEntryKey) gatewayState {
	e := ha.entries[key]
	if e == nil {
		return gatewayState{role: egwTables.GatewayRoleNone}
	}

	g := e.group
	state := gatewayState{
		role:       egwTables.GatewayRoleNone,
		lease:      g.leaseName,
		activeNode: g.active.nodeName,
		gatewayIP:  g.active.gatewayIP,
		status:     g.status,
	}

	if e.conflict != "" {
		state.activeNode = ""
		state.gatewayIP = netip.Addr{}
		state.status = e.conflict
		return state
	}

	addr := g.addrs[e.egressIP]
	switch {
	case g.active.local:
		state.role = egwTables.GatewayRoleActive
		if b := ha.bindings[e.egressIP]; b != nil {
			state.iface = b.ifName
		} else if addr != nil && addr.bindErr != "" {
			state.status = addr.bindErr
		} else {
			state.status = "egress IP is not assigned"
		}
	case g.candidate:
		state.role = egwTables.GatewayRoleStandby
		if addr != nil {
			state.iface = addr.ifName
			if addr.ifErr != "" {
				// The local node would not be able to serve this gateway.
				state.status = addr.ifErr
			}
		}
	}

	return state
}

// gatewayConfigLocked returns the gateway configuration of a highly
// available gateway of a policy. The second return value is false if there
// is no active gateway.
func (ha *haManager) gatewayConfigLocked(config *PolicyConfig, index int) (gatewayConfig, bool) {
	m := ha.manager

	gwc := gatewayConfig{
		egressIP4: EgressIPNotFoundIPv4,
		egressIP6: EgressIPNotFoundIPv6,
		gatewayIP: GatewayNotFoundIPv4,
	}

	e := ha.entries[haEntryKey{policy: config.id, index: index}]
	if e == nil || e.conflict != "" || !e.group.active.gatewayIP.IsValid() {
		return gwc, false
	}

	gwc.gatewayIP = e.group.active.gatewayIP
	if !e.group.active.local {
		return gwc, true
	}

	// The local node is the active gateway. Matching traffic is dropped by
	// the datapath for as long as the egress IP is not assigned.
	b := ha.bindings[e.egressIP]
	if b == nil {
		return gwc, true
	}

	var otherIP4, otherIP6 netip.Addr
	if b.mode == v2.EgressGatewayHAModeL2 {
		gwc.ifaceName = b.ifName
		if b.egressViaDevice {
			gwc.egressIfindex = uint32(b.ifIndex)
		}
		if m.nodeAddrTable != nil {
			otherIP4, otherIP6 = deviceGetPrimaryAddresses(m, b.ifName)
		}
	}

	// Only the egress IP is highly available. Traffic of the other address
	// family leaves with the primary address of the same device, if any.
	if e.egressIP.Is4() {
		otherIP4 = e.egressIP
	} else {
		otherIP6 = e.egressIP
	}

	if config.v4Needed && otherIP4.IsValid() {
		gwc.egressIP4 = otherIP4
	}
	if config.v6Needed && otherIP6.IsValid() {
		gwc.egressIP6 = otherIP6
	}
	gwc.localNodeConfiguredAsGateway = true

	return gwc, true
}

// nodeMatches returns true if the node is selected by the node selector of a
// gateway.
func nodeMatches(selector *policyTypes.LabelSelector, node *nodeTypes.Node) bool {
	return policyTypes.Matches(selector, labels.K8sSet(node.Labels))
}
