// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"

	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/datapath/linux/netdevice"
	"github.com/cilium/cilium/pkg/datapath/linux/route"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/tables"
	egwTables "github.com/cilium/cilium/pkg/egressgateway/tables"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/logging/logfields"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/time"
)

// policyGatewayConfig is the internal representation of an egress gateway,
// describing which node should act as egress gateway for a given policy.
type policyGatewayConfig struct {
	nodeSelector *policyTypes.LabelSelector
	iface        string
	egressIP     netip.Addr

	// ha is the high availability configuration of the gateway. It is nil
	// if the gateway is not highly available.
	ha *haGatewayConfig
}

// gatewayState is the state of a gateway of a policy that is exposed through
// the egress gateways table.
type gatewayState struct {
	// activeNode is the name of the node acting as gateway
	activeNode string
	// gatewayIP is the IP of the node acting as gateway
	gatewayIP netip.Addr
	// role is the role of the local node
	role egwTables.GatewayRole
	// iface is the interface of the local node holding the egress IP
	iface string
	// lease is the name of the lease used to elect the active node
	lease string
	// status describes why the gateway is not operational
	status string
}

// gatewayConfig is the gateway configuration derived at runtime from a policy.
//
// Some of these fields are derived from the running system as the policy may
// specify only the egress IP (and so we need to figure out which interface has
// that IP assigned to) or the interface (and in this case we need to find the
// first IPv4 assigned to that).
type gatewayConfig struct {
	// ifaceName is the name of the interface used to SNAT traffic
	ifaceName string
	// egressIfindex is the ifindex of the interface used to SNAT traffic
	egressIfindex uint32
	// egressIP4 is the IP used to SNAT traffic with IPv4 policies
	egressIP4 netip.Addr
	// egressIP6 is the IP used to SNAT traffic with IPv6 policies
	egressIP6 netip.Addr
	// gatewayIP is the node internal IP of the gateway
	gatewayIP netip.Addr
	// localNodeConfiguredAsGateway tells if the local node is configured to
	// act as an egress gateway node for this config.
	// This information is used to decide if it is necessary to relax the rp_filter
	// on the interface used to SNAT traffic
	localNodeConfiguredAsGateway bool
}

// PolicyConfig is the internal representation of CiliumEgressGatewayPolicy.
type PolicyConfig struct {
	// id is the parsed config name and namespace
	id types.NamespacedName

	endpointSelectors []*policyTypes.LabelSelector
	nodeSelectors     []*policyTypes.LabelSelector
	dstCIDRs          []netip.Prefix
	excludedCIDRs     []netip.Prefix
	policyGwConfigs   []policyGatewayConfig
	gatewayConfigs    []gatewayConfig
	matchedEndpoints  map[endpointID]*endpointMetadata
	v4Needed          bool
	v6Needed          bool

	// labels are the labels of the policy
	labels map[string]string

	// creationTimestamp is the time at which the policy has been created
	creationTimestamp time.Time

	// gatewayStates holds the state of each of the gateways in
	// policyGwConfigs, in the same order.
	gatewayStates []gatewayState
}

// PolicyID includes policy name and namespace
type policyID = types.NamespacedName

// matchesEndpointLabels determines if the given endpoint is a match for the
// policy config based on matching labels.
func (config *PolicyConfig) matchesEndpointLabels(endpointInfo *endpointMetadata) bool {
	labelsToMatch := labels.K8sSet(endpointInfo.labels)

	for i := range config.endpointSelectors {
		if policyTypes.Matches(config.endpointSelectors[i], labelsToMatch) {
			return true
		}
	}
	return false
}

// matchesNodeLabels determines if the given node lables is a match for the
// policy config based on matching labels.
func (config *PolicyConfig) matchesNodeLabels(nodeLabels map[string]string) bool {
	if len(config.nodeSelectors) == 0 {
		return true
	}
	labelsToMatch := labels.K8sSet(nodeLabels)
	for i := range config.nodeSelectors {
		if policyTypes.Matches(config.nodeSelectors[i], labelsToMatch) {
			return true
		}
	}
	return false
}

// updateMatchedEndpointIDs update the policy's cache of matched endpoint IDs
func (config *PolicyConfig) updateMatchedEndpointIDs(epDataStore map[endpointID]*endpointMetadata, nodesAddresses2Labels map[string]map[string]string) {
	config.matchedEndpoints = make(map[endpointID]*endpointMetadata)
	for _, endpoint := range epDataStore {
		if config.matchesEndpointLabels(endpoint) && config.matchesNodeLabels(nodesAddresses2Labels[endpoint.nodeIP]) {
			config.matchedEndpoints[endpoint.id] = endpoint
		}
	}
}

func (config *policyGatewayConfig) selectsNodeAsGateway(node nodeTypes.Node) bool {
	return policyTypes.Matches(config.nodeSelector, labels.K8sSet(node.Labels))
}

// isHighlyAvailable returns true if at least one of the gateways of the
// policy is highly available.
func (config *PolicyConfig) isHighlyAvailable() bool {
	return slices.ContainsFunc(config.policyGwConfigs, func(gc policyGatewayConfig) bool {
		return gc.ha != nil
	})
}

func (config *PolicyConfig) regenerateGatewayConfig(manager *Manager) {
	config.gatewayConfigs = make([]gatewayConfig, 0, len(config.policyGwConfigs))
	config.gatewayStates = make([]gatewayState, len(config.policyGwConfigs))

	for i, policyGwc := range config.policyGwConfigs {
		state := &config.gatewayStates[i]
		state.role = egwTables.GatewayRoleNone

		if policyGwc.ha != nil {
			// The gateway node is not the first matching one, but the one
			// elected by the matching nodes.
			if manager.ha == nil {
				state.status = "highly available egress gateways are not enabled"
				continue
			}

			*state = manager.ha.gatewayStateLocked(haEntryKey{policy: config.id, index: i})
			if gwc, found := manager.ha.gatewayConfigLocked(config, i); found {
				config.gatewayConfigs = append(config.gatewayConfigs, gwc)
			}
			continue
		}

		gwc := gatewayConfig{
			egressIP4: netip.IPv4Unspecified(),
			egressIP6: netip.IPv6Unspecified(),
			gatewayIP: GatewayNotFoundIPv4,
		}

		for _, node := range manager.nodes {
			if !policyGwc.selectsNodeAsGateway(node) {
				continue
			}

			addr := node.GetNodeIP(false)
			if !addr.IsValid() {
				continue
			}
			gwc.gatewayIP = addr
			state.activeNode = node.Name
			state.gatewayIP = addr

			if node.IsLocal() {
				// The local node is the gateway, whether it is able to
				// select the egress IP or not.
				state.role = egwTables.GatewayRoleActive

				err := gwc.deriveFromPolicyGatewayConfig(manager, &policyGwc, config.v4Needed, config.v6Needed)
				if err != nil {
					manager.logger.Error(
						"Failed to derive policy gateway configuration",
						logfields.Error, err,
						logfields.CiliumEgressGatewayPolicyName, config.id,
						logfields.Interface, policyGwc.iface,
						logfields.EgressIP, policyGwc.egressIP,
					)
					state.status = err.Error()
				} else {
					state.iface = gwc.ifaceName
				}
			}

			break
		}

		if gwc.gatewayIP == GatewayNotFoundIPv4 {
			state.status = "no gateway node found"
			continue
		}

		config.gatewayConfigs = append(config.gatewayConfigs, gwc)
	}

	if len(config.gatewayConfigs) == 0 {
		config.gatewayConfigs = append(config.gatewayConfigs, config.noGatewayConfig(manager))
	}
}

// noGatewayConfig returns the gateway configuration of a policy which does
// not have any usable gateway.
func (config *PolicyConfig) noGatewayConfig(manager *Manager) gatewayConfig {
	gwc := gatewayConfig{
		egressIP4: netip.IPv4Unspecified(),
		egressIP6: netip.IPv6Unspecified(),
		gatewayIP: GatewayNotFoundIPv4,
	}

	if !config.isHighlyAvailable() {
		return gwc
	}

	// Without a gateway, the datapath drops the matching traffic of the local
	// endpoints, but forwards the one received from other nodes with its
	// source address left as it is. The other nodes may still consider the
	// local node to be the active node of a highly available gateway: they
	// may not have noticed yet that it gave up, or it may be named by a lease
	// it did not get to release. The traffic they send has to be dropped
	// instead of leaving the cluster with the address of the endpoint.
	//
	// This is what the datapath does on a gateway node without an egress IP,
	// for the traffic of the local endpoints as well.
	localNode := manager.localNodeLocked()
	if localNode == nil {
		return gwc
	}
	if addr := localNode.GetNodeIP(false); addr.IsValid() {
		gwc.gatewayIP = addr
		gwc.egressIP4 = EgressIPNotFoundIPv4
		gwc.egressIP6 = EgressIPNotFoundIPv6
	}

	return gwc
}

func deviceGetPrimaryAddresses(manager *Manager, iface string) (netip.Addr, netip.Addr) {
	var primaryIP4, primaryIP6 netip.Addr

	addrs := manager.nodeAddrTable.List(manager.db.ReadTxn(), tables.NodeAddressesByDeviceName(iface))
	for addr := range addrs {
		if !addr.Primary {
			continue
		}

		if addr.Addr.Is4() {
			primaryIP4 = addr.Addr
		} else if addr.Addr.Is6() {
			primaryIP6 = addr.Addr
		}
	}

	return primaryIP4, primaryIP6
}

// getDeviceWithAddress returns the device that owns the given address. This is
// either the device that the address is assigned to, or the device that the
// node address was derived from. The latter covers addresses that are owned by
// the node through a local route without being assigned to any device, such as
// the IPs of GCE forwarding rules that target the instance.
func getDeviceWithAddress(manager *Manager, addr netip.Addr) *tables.Device {
	txn := manager.db.ReadTxn()

	for dev := range manager.deviceTable.All(txn) {
		if dev.HasIP(addr) {
			return dev
		}
	}

	for nodeAddr := range manager.nodeAddrTable.All(txn) {
		if nodeAddr.Addr != addr || nodeAddr.DeviceName == tables.WildcardDeviceName {
			continue
		}

		if dev, _, found := manager.deviceTable.Get(txn, tables.DeviceByName(nodeAddr.DeviceName)); found {
			return dev
		}
	}

	return nil
}

// deriveFromPolicyGatewayConfig retrieves all the missing gateway configuration
// data (such as egress IP or interface) given a policy egress gateway config
func (gwc *gatewayConfig) deriveFromPolicyGatewayConfig(manager *Manager, gc *policyGatewayConfig, v4Needed bool, v6Needed bool) error {
	var err error
	var egressIP4, egressIP6 netip.Addr

	gwc.localNodeConfiguredAsGateway = false
	gwc.egressIP4 = EgressIPNotFoundIPv4
	gwc.egressIP6 = EgressIPNotFoundIPv6

	switch {
	case gc.iface != "":
		// If the gateway config specifies an interface, use the first IPv4/v6 assigned to that
		// interface as egress IPs
		gwc.ifaceName = gc.iface

		dev, _, found := manager.deviceTable.Get(manager.db.ReadTxn(), tables.DeviceByName(gc.iface))
		if found {
			gwc.egressIfindex = uint32(dev.Index)

			egressIP4, egressIP6 = deviceGetPrimaryAddresses(manager, dev.Name)
			if v4Needed && !egressIP4.IsValid() {
				return fmt.Errorf("failed to retrieve IPv4 address for egress interface")
			}

			if v6Needed && !egressIP6.IsValid() {
				return fmt.Errorf("failed to retrieve IPv6 address for egress interface")
			}
		} else {
			iface, err := safenetlink.LinkByName(gwc.ifaceName)
			if err != nil {
				return fmt.Errorf("failed to retrieve egress interface %s: %w", gc.iface, err)
			}

			gwc.egressIfindex = uint32(iface.Attrs().Index)

			if v4Needed {
				egressIP4, err = netdevice.GetIfaceFirstIPv4Address(gc.iface)
				if err != nil {
					return fmt.Errorf("failed to retrieve IPv4 address for egress interface: %w", err)
				}
			}

			if v6Needed {
				egressIP6, err = netdevice.GetIfaceFirstIPv6Address(gc.iface)
				if err != nil {
					return fmt.Errorf("failed to retrieve IPv6 address for egress interface: %w", err)
				}
			}
		}
	case gc.egressIP.IsValid():
		// If the gateway config specifies an egress IP, use the interface with that IP as egress
		// interface.
		dev := getDeviceWithAddress(manager, gc.egressIP)
		if dev != nil {
			gwc.ifaceName = dev.Name

			if gc.egressIP.Is4() {
				egressIP4 = gc.egressIP

				if v6Needed {
					_, egressIP6 = deviceGetPrimaryAddresses(manager, dev.Name)
					if !egressIP6.IsValid() {
						return fmt.Errorf("failed to retrieve IPv6 address for egress interface")
					}
				}
			} else if gc.egressIP.Is6() {
				egressIP6 = gc.egressIP

				if v4Needed {
					egressIP4, _ = deviceGetPrimaryAddresses(manager, dev.Name)
					if !egressIP4.IsValid() {
						return fmt.Errorf("failed to retrieve IPv4 address for egress interface")
					}
				}
			}
		} else {
			if gc.egressIP.Is4() {
				egressIP4 = gc.egressIP

				gwc.ifaceName, err = netdevice.GetIfaceWithIPv4Address(gc.egressIP)
				if err != nil {
					return fmt.Errorf("failed to retrieve interface with egress IP: %w", err)
				}

				if v6Needed {
					egressIP6, err = netdevice.GetIfaceFirstIPv6Address(gwc.ifaceName)
					if err != nil {
						return fmt.Errorf("failed to retrieve IPv6 address for egress interface: %w", err)
					}
				}
			} else if gc.egressIP.Is6() {
				egressIP6 = gc.egressIP

				gwc.ifaceName, err = netdevice.GetIfaceWithIPv6Address(gc.egressIP)
				if err != nil {
					return fmt.Errorf("failed to retrieve interface with IPv6 egress IP: %w", err)
				}

				if v4Needed {
					egressIP4, err = netdevice.GetIfaceFirstIPv4Address(gwc.ifaceName)
					if err != nil {
						return fmt.Errorf("failed to retrieve IPv4 address for egress interface: %w", err)
					}
				}
			}
		}
	default:
		// If the gateway config doesn't specify any egress IP or interface, use the
		// interface with the IPv4 default route

		if v4Needed {
			iface, err := route.NodeDeviceWithDefaultRoute(manager.logger, true, false)
			if err != nil {
				return fmt.Errorf("failed to find interface with IPv4 default route: %w", err)
			}

			gwc.ifaceName = iface.Attrs().Name
			gwc.egressIfindex = uint32(iface.Attrs().Index)

			egressIP4, err = netdevice.GetIfaceFirstIPv4Address(gwc.ifaceName)
			if err != nil {
				return fmt.Errorf("failed to retrieve IPv4 address for egress interface: %w", err)
			}
		}

		if v6Needed {
			iface, err := route.NodeDeviceWithDefaultRoute(manager.logger, false, true)
			if err != nil {
				return fmt.Errorf("failed to find interface with IPv6 default route: %w", err)
			}

			// Check that the two default routes point to the same interface
			if gwc.ifaceName != "" && iface.Attrs().Name != gwc.ifaceName {
				return fmt.Errorf("IPv6 default route interface doesn't match IPv4 default route interface")
			}

			gwc.ifaceName = iface.Attrs().Name
			gwc.egressIfindex = uint32(iface.Attrs().Index)

			egressIP6, err = netdevice.GetIfaceFirstIPv6Address(gwc.ifaceName)
			if err != nil {
				return fmt.Errorf("failed to retrieve IPv6 address for egress interface: %w", err)
			}
		}
	}

	if v4Needed {
		gwc.egressIP4 = egressIP4
	}
	if v6Needed {
		gwc.egressIP6 = egressIP6
	}
	gwc.localNodeConfiguredAsGateway = true

	return nil
}

func computeEndpointHash(endpointUID types.UID) uint32 {
	h := fnv.New32a()
	h.Write([]byte(endpointUID))
	return h.Sum32()
}

// forEachEndpointAndCIDR iterates through each combination of endpoints and
// destination/excluded CIDRs of the receiver policy, and for each of them it
// calls the f callback function passing the given endpoint and CIDR, together
// with a boolean value indicating if the CIDR belongs to the excluded ones and
// the gatewayConfig of the receiver policy.
// For multigateway policies the gateways are ordered by IP and paired with each
// endpoint using the hash of the endpoint UID.
func (config *PolicyConfig) forEachEndpointAndCIDR(f func(netip.Addr, netip.Prefix, bool, *gatewayConfig)) {
	// Sort gateways to get consistent assignments across nodes.
	slices.SortFunc(config.gatewayConfigs, func(a, b gatewayConfig) int {
		return a.gatewayIP.Compare(b.gatewayIP)
	})

	for _, endpoint := range config.matchedEndpoints {
		var gateway *gatewayConfig
		if len(config.gatewayConfigs) > 1 {
			index := computeEndpointHash(endpoint.id) % uint32(len(config.gatewayConfigs))
			gateway = &config.gatewayConfigs[index]
		} else {
			gateway = &config.gatewayConfigs[0]
		}

		for _, endpointIP := range endpoint.ips {
			isExcludedCIDR := false
			for _, dstCIDR := range config.dstCIDRs {
				f(endpointIP, dstCIDR, isExcludedCIDR, gateway)
			}

			isExcludedCIDR = true
			for _, excludedCIDR := range config.excludedCIDRs {
				f(endpointIP, excludedCIDR, isExcludedCIDR, gateway)
			}
		}
	}
}

func parseEgressGateway(egressGateway *v2.EgressGateway) (*policyGatewayConfig, error) {
	if egressGateway == nil {
		return nil, fmt.Errorf("egressGateway can't be empty")
	}

	ha, err := parseHAGatewayConfig(egressGateway)
	if err != nil {
		return nil, err
	}

	if egressGateway.Interface != "" && egressGateway.EgressIP != "" {
		return nil, fmt.Errorf("gateway configuration can't specify both an interface and an egress IP")
	}

	policyGwc := &policyGatewayConfig{
		nodeSelector: policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, egressGateway.NodeSelector)),
		iface:        egressGateway.Interface,
		ha:           ha,
	}

	// EgressIP is not a required field, validate and parse it only if non-empty
	if egressGateway.EgressIP != "" {
		addr, err := netip.ParseAddr(egressGateway.EgressIP)
		if err != nil {
			return nil, fmt.Errorf("failed to parse egress IP %s: %w", egressGateway.EgressIP, err)
		}

		// An IPv4-mapped IPv6 address is the IPv4 address it maps.
		policyGwc.egressIP = addr.Unmap()
	}

	// The egress IP of a highly available gateway is assigned to a device
	// and announced to the network.
	if ha != nil && !policyGwc.egressIP.IsGlobalUnicast() {
		return nil, fmt.Errorf("egress IP %s of a highly available gateway must be a unicast address "+
			"which is neither a loopback nor a link-local address", policyGwc.egressIP)
	}

	return policyGwc, nil
}

// ParseCEGP takes a CiliumEgressGatewayPolicy CR and converts to PolicyConfig,
// the internal representation of the egress gateway policy
func ParseCEGP(cegp *v2.CiliumEgressGatewayPolicy) (*PolicyConfig, error) {
	var endpointSelectorList []*policyTypes.LabelSelector
	var nodeSelectorList []*policyTypes.LabelSelector
	var dstCidrList []netip.Prefix
	var excludedCIDRs []netip.Prefix
	var policyGwConfigs []policyGatewayConfig
	var v4Needed, v6Needed bool

	allowAllNamespacesRequirement := slim_metav1.LabelSelectorRequirement{
		Key:      k8sConst.PodNamespaceLabel,
		Operator: slim_metav1.LabelSelectorOpExists,
	}

	name := cegp.ObjectMeta.Name
	if name == "" {
		return nil, fmt.Errorf("must have a name")
	}

	destinationCIDRs := cegp.Spec.DestinationCIDRs
	if destinationCIDRs == nil {
		return nil, fmt.Errorf("destinationCIDRs can't be empty")
	}

	for _, egressGateway := range cegp.Spec.EgressGateways {
		policyGwc, err := parseEgressGateway(&egressGateway)
		if err != nil {
			return nil, err
		}
		policyGwConfigs = append(policyGwConfigs, *policyGwc)
	}

	// If there are any elements in EgressGateways skip the EgressGateway field.
	if len(policyGwConfigs) == 0 {
		egressGateway := cegp.Spec.EgressGateway
		policyGwc, err := parseEgressGateway(egressGateway)
		if err != nil {
			return nil, err
		}
		policyGwConfigs = append(policyGwConfigs, *policyGwc)
	}

	for _, cidr := range destinationCIDRs {
		dstCidrList = append(dstCidrList, cidr.Prefix)
		if cidr.Addr().Is6() {
			v6Needed = true
		} else {
			v4Needed = true
		}
	}

	for _, cidr := range cegp.Spec.ExcludedCIDRs {
		excludedCIDRs = append(excludedCIDRs, cidr.Prefix)
	}

	for _, egressRule := range cegp.Spec.Selectors {
		if egressRule.NodeSelector != nil {
			nodeSelectorList = append(
				nodeSelectorList,
				policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, egressRule.NodeSelector)))
		}
		if egressRule.NamespaceSelector != nil {
			prefixedNsSelector := egressRule.NamespaceSelector.DeepCopy()
			matchLabels := map[string]string{}
			// We use our own special label prefix for namespace metadata,
			// thus we need to prefix that prefix to all NamespaceSelector.MatchLabels
			for k, v := range egressRule.NamespaceSelector.MatchLabels {
				matchLabels[policy.JoinPath(k8sConst.PodNamespaceMetaLabels, k)] = v
			}

			prefixedNsSelector.MatchLabels = matchLabels

			// We use our own special label prefix for namespace metadata,
			// thus we need to prefix that prefix to all NamespaceSelector.MatchLabels
			for i, lsr := range egressRule.NamespaceSelector.MatchExpressions {
				lsr.Key = policy.JoinPath(k8sConst.PodNamespaceMetaLabels, lsr.Key)
				prefixedNsSelector.MatchExpressions[i] = lsr
			}

			// Empty namespace selector selects all namespaces (i.e., a namespace
			// label exists).
			if len(egressRule.NamespaceSelector.MatchLabels) == 0 && len(egressRule.NamespaceSelector.MatchExpressions) == 0 {
				prefixedNsSelector.MatchExpressions = []slim_metav1.LabelSelectorRequirement{allowAllNamespacesRequirement}
			}

			endpointSelectorList = append(
				endpointSelectorList,
				policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, prefixedNsSelector, egressRule.PodSelector)))
		} else if egressRule.PodSelector != nil {
			endpointSelectorList = append(
				endpointSelectorList,
				policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, egressRule.PodSelector)))
		} else {
			return nil, fmt.Errorf("cannot have both nil namespace selector and nil pod selector")
		}
	}

	return &PolicyConfig{
		endpointSelectors: endpointSelectorList,
		nodeSelectors:     nodeSelectorList,
		dstCIDRs:          dstCidrList,
		excludedCIDRs:     excludedCIDRs,
		matchedEndpoints:  make(map[endpointID]*endpointMetadata),
		policyGwConfigs:   policyGwConfigs,
		v4Needed:          v4Needed,
		v6Needed:          v6Needed,
		labels:            maps.Clone(cegp.Labels),
		creationTimestamp: cegp.CreationTimestamp.Time,
		id: types.NamespacedName{
			Name: name,
		},
	}, nil
}

// ParseCEGPConfigID takes a CiliumEgressGatewayPolicy CR and returns only the config id
func ParseCEGPConfigID(cegp *v2.CiliumEgressGatewayPolicy) types.NamespacedName {
	return policyID{
		Name: cegp.Name,
	}
}
