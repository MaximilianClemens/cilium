..
    This file was not reviewed by a human before submission.

.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _egress-gateway:

**************
Egress Gateway
**************

The egress gateway feature routes all IPv4 and IPv6 connections originating from
pods and destined to specific cluster-external CIDRs through particular nodes,
from now on called "gateway nodes".

When the egress gateway feature is enabled and egress gateway policies are in
place, matching packets that leave the cluster are masqueraded with selected,
predictable IPs associated with the gateway nodes. As an example, this feature
can be used in combination with legacy firewalls to allow traffic to legacy
infrastructure only from specific pods within a given namespace. The pods
typically have ever-changing IP addresses, and even if masquerading was to be
used as a way to mitigate this, the IP addresses of nodes can also change
frequently over time.

This document explains how to enable the egress gateway feature and how to
configure egress gateway policies to route and SNAT the egress traffic for a
specific workload.

.. note::

    This guide assumes that Cilium has been correctly installed in your
    Kubernetes cluster. Please see :ref:`k8s_quick_install` for more
    information. If unsure, run ``cilium status`` and validate that Cilium is up
    and running.

.. admonition:: Video
  :class: attention

  For more insights on Cilium's Egress Gateway, check out `eCHO episode 76: Cilium Egress Gateway <https://www.youtube.com/watch?v=zEQdgNGa7bg>`__.

Preliminary Considerations
==========================

Cilium must make use of network-facing interfaces and IP addresses present on
the designated gateway nodes. These interfaces and IP addresses must be
provisioned and configured by the operator based on their networking
environment. The process is highly-dependent on said networking environment. For
example, in AWS/EKS, and depending on the requirements, this may mean creating
one or more Elastic Network Interfaces with one or more IP addresses and
attaching them to instances that serve as gateway nodes so that AWS can
adequately route traffic flowing from and to the instances. Other cloud
providers have similar networking requirements and constructs.

Additionally, the enablement of the egress gateway feature requires that both
BPF masquerading and the kube-proxy replacement are enabled.

.. note::

   When running with the CNI chaining (e.g., :ref:`chaining_aws_cni`), set the
   Helm option ``cni.enableRouteMTUForCNIChaining`` to ``true`` to force Cilium
   to set a correct MTU for Pods. Otherwise, traffic redirected to the gateway
   nodes through a tunnel might get fragmented, which can lead to a network
   performance degradation.

Delay for enforcement of egress policies on new pods
----------------------------------------------------

When new pods are started, there is a delay before egress gateway policies are
applied for those pods. That means traffic from those pods may leave the
cluster with a source IP address (pod IP or node IP) that doesn't match the
egress gateway IP. That egressing traffic will also not be redirected through
the gateway node.

.. _egress-gateway-incompatible-features:

Incompatibility with other features
-----------------------------------

Because egress gateway isn't compatible with identity allocation mode ``kvstore``,
you must use Kubernetes as Cilium's identity store (``identityAllocationMode``
set to ``crd``). This is the default setting for new installations.

Egress gateway is not compatible with the Cluster Mesh feature. The gateway selected
by an egress gateway policy must be in the same cluster as the selected pods.

Egress gateway is not compatible with the CiliumEndpointSlice feature
(see :gh-issue:`24833` for details).

Enable egress gateway
=====================

The egress gateway feature and all the requirements can be enabled as follow:

.. tabs::
    .. group-tab:: Helm

        .. cilium-helm-upgrade::
           :namespace: kube-system
           :extra-args: --reuse-values
           :set: egressGateway.enabled=true
                 bpf.masquerade=true
                 kubeProxyReplacement=true

    .. group-tab:: ConfigMap

        .. code-block:: yaml

            enable-bpf-masquerade: true
            enable-egress-gateway: true
            kube-proxy-replacement: true

Rollout both the agent pods and the operator pods to make the changes effective:

.. code-block:: shell-session

    $ kubectl rollout restart ds cilium -n kube-system
    $ kubectl rollout restart deploy cilium-operator -n kube-system

Writing egress gateway policies
===============================

The API provided by Cilium to drive the egress gateway feature is the
``CiliumEgressGatewayPolicy`` resource.

Metadata
--------

``CiliumEgressGatewayPolicy`` is a cluster-scoped custom resource definition, so a
``.metadata.namespace`` field should not be specified.

.. code-block:: yaml

    apiVersion: cilium.io/v2
    kind: CiliumEgressGatewayPolicy
    metadata:
      name: example-policy

To target pods belonging to a given namespace only labels/expressions should be
used instead (as described below).

Selecting source pods
---------------------

The ``selectors`` field of a ``CiliumEgressGatewayPolicy`` resource is used to
select source pods via a label selector. This can be done using ``matchLabels``:

.. code-block:: yaml

    selectors:
    - podSelector:
        matchLabels:
          labelKey: labelVal

It can also be done using ``matchExpressions``:

.. code-block:: yaml

    selectors:
    - podSelector:
        matchExpressions:
        - {key: testKey, operator: In, values: [testVal]}
        - {key: testKey2, operator: NotIn, values: [testVal2]}

Moreover, multiple ``podSelector`` can be specified:

.. code-block:: text

    selectors:
    - podSelector:
      [..]
    - podSelector:
      [..]

To select pods belonging to a given namespace, the special
``io.kubernetes.pod.namespace`` label should be used.

To only select pods on certain nodes, you can use the ``nodeSelector``:

.. code-block:: yaml

    selectors:
    - podSelector:
        matchLabels:
          labelKey: labelVal
      nodeSelector:
        matchLabels:
          nodeLabelKey: nodeLabelVal

.. note::
    Only security identities will be taken into account.
    See :ref:`identity-relevant-labels` for more information.
    ``nodeSelector`` cannot be used alone, it must be used together with ``podSelector``.


Selecting the destination
-------------------------

One or more destination CIDRs can be specified with ``destinationCIDRs``:

.. code-block:: yaml

    destinationCIDRs:
    - "a.b.c.d/32"
    - "e.f.g.0/24"
    - "a:b::/48"

.. note::

    Any IP belonging to these ranges which is also an internal cluster IP (e.g.
    pods, nodes, Kubernetes API server) will be excluded from the egress gateway
    SNAT logic.

It's possible to specify exceptions to the ``destinationCIDRs`` list with
``excludedCIDRs``:

.. code-block:: yaml

    destinationCIDRs:
    - "a.b.0.0/16"
    - "a:b::/48"
    excludedCIDRs:
    - "a.b.c.0/24"
    - "a:b:c::/64"

In this case traffic destined to the ``a.b.0.0/16`` CIDR, except for the
``a.b.c.0/24`` destination, will go through egress gateway and leave the cluster
with the designated egress IP.

Selecting and configuring the gateway node
------------------------------------------

The node that should act as gateway node for a given policy can be configured
with the ``egressGateway`` field. The node is matched based on its labels, with
the ``nodeSelector`` field:

.. code-block:: yaml

  egressGateway:
    nodeSelector:
      matchLabels:
        testLabel: testVal

.. note::

    In case multiple nodes are a match for the given set of labels, the
    first node in lexical ordering based on their name will be selected.
    To let the matching nodes elect the gateway node and take over from each
    other, see :ref:`egress-gateway-ha`.

.. note::

    If there is no match for the given set of labels, Cilium drops the
    traffic that matches the destination CIDR(s).

The policy needs to select the egress network interface on a gateway node,
and the IP addresses that should be used to SNAT traffic. There are 3 different ways
this can be achieved:

1. By specifying the interface:

   .. code-block:: yaml

     egressGateway:
       nodeSelector:
         matchLabels:
           testLabel: testVal
       interface: ethX

   In this case the first IPv4 and IPv6 addresses assigned to the ``ethX`` interface
   will be used.

2. By explicitly specifying the egress IP. Here the egress network interface is
   determined dynamically for each packet, by performing a route lookup in the datapath.

   .. code-block:: yaml

     egressGateway:
       nodeSelector:
         matchLabels:
           testLabel: testVal
       egressIP: a.b.c.d

   .. warning::

     The egress IP must be owned by the gateway node. That is, it must either be
     assigned to a network device on the node, or, for an IPv4 egress IP, be
     configured as a local route on a network device that Cilium is running on
     (for example ``ip route add local a.b.c.d/32 dev ethX``).

   .. note::

     On Google Compute Engine (including GKE), the guest agent installs IPv4 addresses
     that are forwarded to an instance (for example the IP of a forwarding rule that
     targets the instance) as local routes. Such an IP can therefore be used as egress
     IP on the gateway node that it is forwarded to. You can check this with
     ``ip route show table local`` on the gateway node.

3. By omitting both ``egressIP`` and ``interface`` properties. This selects the
   network interface with the default route as the egress interface, and the
   first IPv4 and IPv6 addresses on this interface as the egress IPs.

   .. code-block:: yaml

     egressGateway:
       nodeSelector:
         matchLabels:
           testLabel: testVal

Regardless of which way the egress IP is configured, the user must ensure that
Cilium is running on the selected network interface, by setting the ``--devices``
agent option accordingly.

.. warning::

   The ``egressIP`` and ``interface`` properties cannot both be specified in the ``egressGateway`` spec. Egress Gateway Policies that contain both of these properties will be ignored by Cilium.

.. note::

   When Cilium is unable to select the Egress IP for an Egress Gateway policy (for example because the specified ``egressIP`` is not owned by the
   gateway node), then the gateway node will drop traffic that matches the policy with the reason ``No Egress IP configured``.

.. note::

   After Cilium has selected the network interface and Egress IP for an Egress Gateway policy (or failed to do so), it does not automatically respond to a change in the
   gateway node's network configuration (for example if an IP address is added or deleted). You can force a fresh selection by re-applying the
   Egress Gateway policy.

Selecting multiple gateway nodes
--------------------------------

It's possible to select multiple gateway nodes in the same policy. In this case, the gateway nodes
can be configured using the ``egressGateways`` list field. Entries on this list have the exact same
configuration options as the ``egressGateway`` field:

.. code-block:: yaml

  egressGateways:
  - nodeSelector:
      matchLabels:
        testLabel: testVal1
  - nodeSelector:
      matchLabels:
        testLabel: testVal2

.. note::

    The same restrictions as with the ``egressGateway`` field apply to each item of the
    ``egressGateways`` list.

.. note::

    When using multiple gateways the source endpoints matched by the policy will still egress traffic
    through a single gateway, not all of them. The endpoints will be assigned to a gateway based on
    its CiliumEndpoint's UID. Hence, an endpoint should use the same gateway during its lifetime
    as long as the gateway nodes matched by the ``nodeSelector`` fields don't change. If a
    ``nodeSelector`` field is added, removed, or modified, or if a node matching one of the
    ``nodeSelector`` fields is added or removed, the list of gateways will change and the endpoints
    will be reassigned.

.. warning::

    As with single-gateway policies, changing the gateway node will break existing egress connections.
    Please read the following :gh-issue:`39245` which tracks this issue.

Example policy
--------------

Below is an example of a ``CiliumEgressGatewayPolicy`` resource that conforms to
the specification above:

.. code-block:: yaml

  apiVersion: cilium.io/v2
  kind: CiliumEgressGatewayPolicy
  metadata:
    name: egress-sample
  spec:
    # Specify which pods should be subject to the current policy.
    # Multiple pod selectors can be specified.
    selectors:
    - podSelector:
        matchLabels:
          org: empire
          class: mediabot
          # The following label selects default namespace
          io.kubernetes.pod.namespace: default
      nodeSelector: # optional, if not specified the policy applies to all nodes
        matchLabels:
          node.kubernetes.io/name: node1 # only traffic from this node will be SNATed
    # Specify which destination CIDR(s) this policy applies to.
    # Multiple CIDRs can be specified.
    destinationCIDRs:
    - "0.0.0.0/0"
    - "::/0"

    # Configure the gateway node.
    egressGateway:
      # Specify which node should act as gateway for this policy.
      nodeSelector:
        matchLabels:
          node.kubernetes.io/name: node2

      # Specify the IP address used to SNAT traffic matched by the policy.
      # It must be owned by the gateway node, either as an IP that is assigned to one of
      # its network interfaces, or as an IPv4 local route.
      egressIP: 10.168.60.100

      # Alternatively it's possible to specify the interface to be used for egress traffic.
      # In this case the first IPv4 and IPv6 addresses assigned to that interface will be used
      # as egress IP.
      # interface: enp0s8

Creating the ``CiliumEgressGatewayPolicy`` resource above would cause all
traffic originating from pods with the ``org: empire`` and ``class: mediabot``
labels in the ``default`` namespace on node ``node1`` and destined to ``0.0.0.0/0`` or ``::/0``
(i.e. all traffic leaving the cluster) to be routed through the gateway node with the
``node.kubernetes.io/name: node2`` label, which will then SNAT said
traffic with the ``10.168.60.100`` egress IP.

Selection of the egress network interface
=========================================

For gateway nodes with multiple network interfaces, Cilium selects the egress
network interface based on the node's routing setup
(``ip route get <externalIP> from <egressIP>``).

.. _egress-gateway-ha:

Highly available egress gateways
================================

Without further configuration, the gateway node of a policy is the first node
in lexical order that matches the ``nodeSelector``, and the egress IP has to be
assigned to that node by other means. When the gateway node fails, the egress
IP does not move to another node.

A highly available egress gateway removes both limitations. The nodes that
match the ``nodeSelector`` elect one active gateway node among themselves. The
Cilium agent on the active node assigns the egress IP to the node and announces
it to the network. When the active node fails, another node takes over the
egress IP.

Enable highly available egress gateways
---------------------------------------

The feature has to be enabled in addition to the egress gateway itself:

.. tabs::
    .. group-tab:: Helm

        .. cilium-helm-upgrade::
           :namespace: kube-system
           :extra-args: --reuse-values
           :set: egressGateway.ha.enabled=true

    .. group-tab:: ConfigMap

        .. code-block:: yaml

            enable-egress-gateway-ha: true

Restart the agent pods to make the change effective:

.. code-block:: shell-session

    $ kubectl rollout restart ds cilium -n kube-system

The agents elect the active node with ``Lease`` resources in the namespace
Cilium is installed in. The Helm chart grants the required permissions. If you
manage RBAC manifests outside of Helm, allow the agents to ``get``, ``list``,
``watch``, ``create``, ``update`` and ``delete`` the ``leases`` of the
``coordination.k8s.io`` API group in that namespace.

Configure a highly available gateway
------------------------------------

Set the ``highAvailability`` field of the gateway, and select with ``mode`` how
the egress IP is announced:

.. code-block:: yaml

  egressGateway:
    nodeSelector:
      matchLabels:
        egress-gateway: "true"
    egressIP: 192.0.2.10
    highAvailability:
      mode: BGP

The ``egressIP`` field is required and the ``interface`` field of the gateway
cannot be used. The egress IP must be a unicast address that is neither a
loopback nor a link-local address. Do not assign the egress IP to the nodes
yourself: Cilium adds it to the active node and removes it again.

The field is also available for the entries of the ``egressGateways`` list.

BGP mode
~~~~~~~~

In ``BGP`` mode, the active node assigns the egress IP to the ``cilium_egw_ha``
dummy interface, which Cilium creates. The egress IP is advertised to the BGP
peers of the active node by the :ref:`BGP Control Plane <bgp_control_plane>`,
when a ``CiliumBGPAdvertisement`` of type ``EgressGateway`` selects the policy.
See :ref:`bgp-adverts-egress-gateway` for the configuration.

This mode requires a kernel with support for dummy interfaces
(``CONFIG_DUMMY``). A node on which Cilium is not able to create the interface
cannot assign the egress IP, see :ref:`egress-gateway-ha-failover`.

L2 mode
~~~~~~~

In ``L2`` mode, the active node assigns the egress IP to one of its network
interfaces and announces it with gratuitous ARP for IPv4, or with unsolicited
neighbor advertisements for IPv6. Use this mode when all the gateway nodes are
attached to the network that the egress IP belongs to.

Cilium selects the interface in this order:

1. The interface set in ``highAvailability.interface``. In this case the egress
   traffic also leaves the node through this interface.
2. The interface with the most specific route without a next hop that covers
   the egress IP. This is the interface attached to the network of the egress
   IP.

Cilium does not fall back to the interface with the default route. Set
``highAvailability.interface`` if the gateway nodes have no route without a next
hop for the network of the egress IP.

.. code-block:: yaml

  egressGateway:
    nodeSelector:
      matchLabels:
        egress-gateway: "true"
    egressIP: 192.0.2.10
    highAvailability:
      mode: L2
      interface: eth1

Cilium must be running on the interface, see the ``--devices`` agent option. A
node on which the interface is missing or down cannot assign the egress IP,
see :ref:`egress-gateway-ha-failover`.

.. _egress-gateway-ha-failover:

Failover
--------

The gateways with the same ``nodeSelector`` share a lease. They are active on
the same node and fail over together.

A node does not take part in the election in these cases:

* The interface of one of the egress IPs is down, or Cilium is not able to
  create the ``cilium_egw_ha`` interface.
* The node has no interface for any of the egress IPs.

The active node gives up the egress IPs in these cases:

* When the agent stops, or the node does not match the ``nodeSelector``
  anymore, the agent removes the egress IPs and releases the lease. Another
  node takes over within a few seconds. This also happens when the agent
  restarts, for example during an upgrade of Cilium.
* When the node is not able to assign one of the egress IPs anymore, for
  example because an interface went down or lost its route to the network of
  the egress IP, the agent does the same.
* When the node fails or loses the connection to the Kubernetes API server,
  another node takes over once the lease has expired. With the default
  settings this takes between 13 and 24 seconds.

An agent that stops has to release its lease before its pod is killed. If the
termination grace period of the agent pods is too short for that, the node is
handled like a failed node: another node takes over once the lease has expired,
unless the agent is running again by then. The default of the
``terminationGracePeriodSeconds`` Helm value, one second, can be too short.

A node that has no interface for some of the egress IPs still takes part in
the election. This can be the case on all the nodes, for example when an egress
IP does not belong to any of their networks, and it must not take down the
other gateways with the same ``nodeSelector``. Such a node leaves the gateways
to the nodes that can assign all the egress IPs: it only takes a lease three
retry periods after the lease has been released, and five retry periods after
it has expired. It then serves the egress IPs that it is able to assign. The
traffic of the other gateways is dropped.

Gateways with different ``nodeSelector`` fields are elected independently, even
if the selectors match the same nodes. If the egress IPs of your gateways
belong to different networks, consider one selector per network, for example
with an additional node label. A node that loses one of the networks then only
gives up the gateways of that network.

The egress IP is assigned with a limited lifetime, which the agent extends each
time it renews the lease. If the agent is not able to renew the lease, the
kernel removes the egress IP before another node can take over. This keeps two
nodes from using the egress IP at the same time.

While no node is active, the traffic that matches the policy is dropped.

.. warning::

    Changing the active node breaks existing egress connections, as with
    gateways that are not highly available. See :gh-issue:`39245`.

In ``BGP`` mode, the peers also have to stop sending return traffic to the node
that was active before. A peer only notices a failed node once the hold timer
has expired, which takes 90 seconds with the default settings, and keeps its
routes even longer when graceful restart is enabled. Consider lower
:ref:`timers <bgp_peer_configuration_timers>` for the peers of the gateway
nodes.

The timing of the election can be changed with the following options. The lease
duration must be a whole number of seconds, and at least the sum of the renew
deadline, the retry period and three seconds. The renew deadline must be
greater than 1.2 times the retry period. The retry period must be at least 100
milliseconds.

====================================== ======================================= =======
Agent option                           Helm value                              Default
====================================== ======================================= =======
``--egress-gateway-ha-lease-duration`` ``egressGateway.ha.leaseDuration``      15s
``--egress-gateway-ha-renew-deadline`` ``egressGateway.ha.leaseRenewDeadline`` 10s
``--egress-gateway-ha-retry-period``   ``egressGateway.ha.leaseRetryPeriod``   2s
====================================== ======================================= =======

Changes to policies and leases
------------------------------

An egress IP can only be used by gateways with the same ``nodeSelector``. If
policies use the same egress IP with different selectors, Cilium serves the
gateways that have the selector of the oldest of these policies, and reports
the other ones in the ``Status`` column of the ``egress-gateways`` table.

A lease only keeps the nodes of one ``nodeSelector`` from using an egress IP at
the same time. The following changes move an egress IP to another lease. The
new active node waits for one lease duration before it assigns the egress IP,
as the previous active node may not have noticed the change yet. The traffic
that matches the policy is dropped in the meantime.

* The ``nodeSelector`` of a gateway is changed. To move a gateway to other
  nodes without this interruption, change the labels of the nodes instead.
* An egress IP is removed from a gateway and added to a gateway with another
  ``nodeSelector`` within one lease duration.

The same applies to a lease that is deleted while a node holds it. Do not
delete the leases of active gateways.

Limitations
-----------

* One node is active for all the gateways with the same ``nodeSelector``. The
  traffic is not balanced between the gateway nodes.
* All the nodes that match a ``nodeSelector`` should be able to assign all the
  egress IPs of the gateways that use it. An active node that cannot assign
  one of the egress IPs does not hand over to a node that becomes able to
  assign all of them later, for example because it joined the cluster after
  the election. The ``Status`` column of the ``egress-gateways`` table shows
  such egress IPs. Restart the agent pod of the active node to hand over.
* When the active node gives up the gateways because it cannot assign one of
  the egress IPs anymore, and no other node is able to assign all of them, the
  gateways with the same ``nodeSelector`` are interrupted for about three retry
  periods.
* The egress IP covers one address family. In ``L2`` mode, traffic of the other
  address family leaves with the primary address of the same interface on the
  active node. In ``BGP`` mode it is dropped. To get a highly available egress
  IP for both address families, create one policy per address family with the
  same ``nodeSelector``.
* The election only takes into account whether a node is able to renew its
  lease and to assign the egress IP. A node stays active when it loses its BGP
  sessions, or the connection to the network of the egress IP while the
  interface stays up.
* Each distinct ``nodeSelector`` has its own lease. With the default settings,
  each node that it selects sends about one request every two seconds to the
  Kubernetes API server for it. These requests count towards the client rate
  limit of the agent, see the ``k8sClientRateLimit`` Helm value. Use the same
  ``nodeSelector`` for gateways that can share their active node, and keep the
  number of distinct selectors per node small.

.. _egress-gateway-ha-verify:

Verify the state
----------------

Each agent shows its view of the gateways in the ``egress-gateways`` table:

.. code-block:: shell-session

    $ kubectl -n kube-system exec <cilium-pod> -- cilium-dbg shell -- db/show egress-gateways
    Policy          Index   EgressIP     Mode   ActiveNode   GatewayIP       Role      Interface       Lease                                             Status
    egress-sample   0       192.0.2.10   BGP    node2        192.168.60.12   standby   cilium_egw_ha   cilium-egw-ha-egress-gateway-in-true-c6eb3b2316

The ``Role`` is ``active`` on the active node, ``standby`` on the other nodes
that take part in the election, and ``none`` on all other nodes. The ``Status``
column shows why a node cannot act as gateway, or why the egress IP is not
assigned. The leases can be listed as follows:

.. code-block:: shell-session

    $ kubectl -n kube-system get leases -l egress-gateway.cilium.io/ha-lease=true

Testing the egress gateway feature
==================================

In this section we are going to show the necessary steps to test the feature.
First we deploy a pod that connects to a cluster-external service. Then we apply
a ``CiliumEgressGatewayPolicy`` and observe that the pod's connection gets
redirected through the Gateway node.
We assume a 2-node cluster with IPs ``192.168.60.11`` (node1) and
``192.168.60.12`` (node2). The client pod gets deployed to node1, and the CEGP
selects node2 as Gateway node.

Create an external service (optional)
-------------------------------------

If you don't have an external service to experiment with, you can use Nginx, as
the server access logs will show from which IP address the request is coming.

Create an nginx service on a Linux node that is external to the existing Kubernetes
cluster, and use it as the destination of the egress traffic:

.. code-block:: shell-session

    $ # Install and start nginx
    $ sudo apt install nginx
    $ sudo systemctl start nginx

In this example, the IP associated with the host running the Nginx instance will
be ``192.168.60.13``.

Deploy client pods
------------------

Deploy a client pod that will be used to connect to the Nginx instance:

.. parsed-literal::

    $ kubectl create -f \ |SCM_WEB|\/examples/kubernetes-dns/dns-sw-app.yaml
    $ kubectl get pods
    NAME                             READY   STATUS    RESTARTS   AGE
    pod/mediabot                     1/1     Running   0          14s

    $ kubectl exec mediabot -- curl http://192.168.60.13:80

Verify from the Nginx access log (or other external services) that the request
is coming from one of the nodes in the Kubernetes cluster. In this example the
access logs should contain something like:

.. code-block:: shell-session

    $ tail /var/log/nginx/access.log
    [...]
    192.168.60.11 - - [04/Apr/2021:22:06:57 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/7.52.1"

since the client pod is running on the node ``192.168.60.11`` it is expected
that, without any Cilium egress gateway policy in place, traffic will leave the
cluster with the IP of the node.

Apply egress gateway policy
---------------------------

Download the ``egress-sample`` Egress Gateway Policy yaml:

.. parsed-literal::

    $ wget \ |SCM_WEB|\/examples/kubernetes-egress-gateway/egress-gateway-policy.yaml

Modify the ``destinationCIDRs`` to include the IP of the host where your
designated external service is running on.

Specifying an IP address in the ``egressIP`` field is optional.
To make things easier in this example, it is possible to comment out that line.
This way, the agent will use the first IPv4 and IPv6 addresses assigned to the interface
for the default route.

To let the policy select the node designated to be the Egress Gateway, apply the
label ``egress-node: true`` to it:

.. code-block:: shell-session

    $ kubectl label nodes <egress-gateway-node> egress-node=true

Note that the Egress Gateway node should be a different node from the one where
the ``mediabot`` pod is running on.

Apply the ``egress-sample`` egress gateway Policy, which will cause all traffic
from the mediabot pod to leave the cluster with the IP of the Egress Gateway node:

.. code-block:: shell-session

    $ kubectl apply -f egress-gateway-policy.yaml

Verify the setup
----------------

We can now verify with the client pod that the policy is working correctly:

.. code-block:: shell-session

    $ kubectl exec mediabot -- curl http://192.168.60.13:80
    <HTML><HEAD><meta http-equiv="content-type" content="text/html;charset=utf-8">
    [...]

The access log from Nginx should show that the request is coming from the
selected Egress IP rather than the one of the node where the pod is running:

.. code-block:: shell-session

    $ tail /var/log/nginx/access.log
    [...]
    192.168.60.100 - - [04/Apr/2021:22:06:57 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/7.52.1"

Troubleshooting
---------------

To troubleshoot a policy that is not behaving as expected, you can view the
egress configuration in a cilium agent (the configuration is propagated to all agents,
so it shouldn't matter which one you pick).

.. code-block:: shell-session

    $ kubectl -n kube-system exec ds/cilium -- cilium-dbg bpf egress list
    Defaulted container "cilium-agent" out of: cilium-agent, config (init), mount-cgroup (init), apply-sysctl-overwrites (init), mount-bpf-fs (init), wait-for-node-init (init), clean-cilium-state (init)
    Source IP    Destination CIDR    Egress IP   Gateway IP
    192.168.2.23 192.168.60.13/32    0.0.0.0     192.168.60.12

The Source IP address matches the IP address of each pod that matches the
policy's ``podSelector``. The Gateway IP address matches the (internal) IP address
of the egress node that matches the policy's ``nodeSelector``. The Egress IP is
0.0.0.0 on all agents except for the one running on the egress gateway node,
where you should see the Egress IP address being used for this traffic (which
will be the ``egressIP`` from the policy, if specified).

If the Egress IP is also 0.0.0.0 on the egress gateway node, then the agent on
that node failed to select the egress IP for the policy, and logs the reason with
the message ``Failed to derive policy gateway configuration``. If the policy
specifies an ``egressIP`` that is configured as a local route, you can check
whether the agent on the gateway node has picked it up as a node address:

.. code-block:: shell-session

    $ kubectl -n kube-system exec <cilium-pod-on-gateway-node> -- cilium-dbg shell -- db/show node-addresses
    Address          NodePort   Primary   DeviceName
    [...]
    a.b.c.d          false      false     ethX

Each agent also lists the gateways of all the policies in the
``egress-gateways`` table, as seen from its node. ``ActiveNode`` and
``GatewayIP`` show the node that acts as gateway. The ``Role`` is ``active`` on
that node and ``none`` on all the other nodes. The ``Status`` column shows why
a gateway is not operational, for example because no node matches the
``nodeSelector``, or because the agent on the gateway node failed to select
the egress IP. See :ref:`egress-gateway-ha-verify` for the gateways that are
highly available.

.. code-block:: shell-session

    $ kubectl -n kube-system exec <cilium-pod-on-gateway-node> -- cilium-dbg shell -- db/show egress-gateways
    Policy          Index   EgressIP     Mode   ActiveNode   GatewayIP       Role     Interface   Lease   Status
    egress-sample   0       192.0.2.10          node2        192.168.60.12   active   eth1

If the egress list shown does not contain entries as expected to match your
policy, check that the pod(s) and egress node are labeled correctly to match
the policy selectors.

Troubleshooting SNAT Connection Limits
--------------------------------------

For more advanced troubleshooting topics please see advanced egress gateway troubleshooting topic for :ref:`SNAT connection limits<snat_connection_limits>`.

