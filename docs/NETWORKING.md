# EVE Networking (Overview)

Edge-nodes powered by EVE are remotely managed, which means that networking and reliable
connectivity play crucial role. Losing connectivity with the controller permanently effectively
means that edge-node becomes unmanageable (exceptions are intentional off-line deployments).

EVE OS must manage both device and application connectivity.
In case of device connectivity, the main challenges and requirements are:

- Support network IO devices from various manufactures (provide proper drivers)
- Support different kinds of network connectivity (ethernet, cellular, WiFi)
- Try to maintain connectivity with the controller
  - fail-over between ports when one stops providing functional connectivity
  - prevent from user accidentally submitting wrong network config
    - test connectivity before committing, fallback to the previous config when test fails
- Spread the load across multiple uplink ports while avoiding costly connections
  (e.g. prefer ethernet over cellular)
- Allow to use network adapters for both EVE management traffic and application traffic
  (resource sharing)

In case of application connectivity, the main challenges and requirements are:

- Create virtualized networking for apps, providing basic services like DHCP, DNS, NAT, etc.
- Allow to secure/limit applications with user-configured firewall rules
- Seamlessly integrate virtual networks with external physical networks
  - Application should not need to be aware of any virtualization layer present between them
    and the external physical networks
- Minimize overhead of the virtualized data-plane

## Architecture & Terminology

Picture below is a high-level depiction of a single edge device running EVE. Multiple
physical network IO ports are portrayed, some used for EVE only, other shared or exclusively
used by applications. Virtual networks are deployed to allow applications communicating
with each other. External connectivity is provided to an application either through a directly
assigned network IO port, or via one or more network ports selected for the given virtual network.

![networking-arch](./images/eve-networking-arch-concepts.png)

Let's clarify the terminology for the main components of the EVE network model.

### Network port

Network port denotes a physical network IO device (ethernet NIC, WiFi module, cellular modem).
See [DEVICE-CONNECTIVITY.md](./DEVICE-CONNECTIVITY.md), section "Physical network ports".

### Network adapter

Network adapter denotes network configuration (MTU, MAC, IP, VLAN, etc.) and logical attributes
(logical & interface names, cost, usage, shared labels) attached to a physical network port.
In EVE API, it is denoted more generically as `System Adapter` (to include all kinds of IO devices,
not just for networking).
More information can be find in [DEVICE-CONNECTIVITY.md](./DEVICE-CONNECTIVITY.md),
section "SystemAdapter".

Inside the application configuration, network adapter is also (confusingly) used to configure
connectivity between the application and a [network instance](#network-instance).

### Network

Network (not to be confused with "Network Instance", see below) is a configuration object
referenced by UUID and containing network configuration (DHCP/static IP config, DNS, NTP config)
that can be assigned to a network port to form a network adapter (the adapter then additionally
defines logical attributes like "usage" and "cost").

The same network configuration can be used for multiple ports.

### Network instance

Network instance (NI for short) is a virtual switch deployed inside an edge-device,
allowing applications (virtual machines or containers) to communicate with one another over
a virtual network.

EVE provides 2 types of network instances:

- **Local**:
  - uses private IP subnet, separated from external networks over NAT
  - traffic between apps and external endpoints is routed and NATed
  - from outside, applications can be accessed only through port forwarding rules
  - provides basic services like: DHCP (with its own IPAM), DNS, access-control,
    HTTP metadata server (e.g. for cloud-init) (For more information on the metadata service consult [ECO-METADATA.md](ECO-METADATA.md))
  - one or more network ports can be attached to network instance to provide
    external connectivity
- **Switch**:
  - simple L2-only switch between connected applications and network ports
  - traffic is only forwarded
  - does not run DHCP server (but can be used in combination with external DHCP server)
  - allows applications to directly connect to external network segments and, conversely,
    permits external endpoints to directly access the applications, without routing or NAT
    in between

Both types of network instances can be air-gapped, i.e., without any network port attached
and thus without external connectivity.

For a comprehensive description of Network Instances, their properties, behavior
and some implementation details, please consult [APP-CONNECTIVITY.md](APP-CONNECTIVITY.md).

In EVE API, network instance is a configuration object identified by UUID.
Application then references UUIDs of network instances to which it should be connected.

### Uplink

Uplink refers to a network adapter used for EVE management, i.e. providing connectivity
with the controller. Multiple adapters can be used for management, and EVE will automatically
fail over between them if any adapter loses connectivity.

## Implementation

EVE networking is built on top of the Linux network stack, further integrated with some
open-source tools. EVE combines standard Linux network features for the data-plane,
such as IP routes, IP rules, Linux bridge, iptables, etc. However, the way these tools
are assembled to implement the EVE network model and to address unique challenges of the edge,
is in some instances somewhat unconventional, separating EVE from the more traditional Linux
distributions, and could be confusing even for experienced Linux users, for example:

- Main IP routing table (`ip route show table main`) is not used, instead every (IP-enabled)
  network adapter and every local network instance has its own routing table, which is selected
  using IP rules by the source IP address of a given packet (see `ip rule list`).
- (L3-enabled) Network adapter for ethernet port is implemented as a bridge which enslaves
  the port and takes its interface name and MAC address - this way we can then use the bridge
  as an IP endpoint and at the same time put application interfaces under this bridge
  to implement (single-port) switch network instance
- If flow logging is enabled, ACLs are implemented by iptables `mangle` table for the most
  part (not `filter`). Traffic flow that should not be allowed is marked with a "DROP mark"
  and routed into a dummy `blackhole` interface. The purpose of this is to ensure that conntrack
  entries are created even for dropped flows, allowing metadata collection for all application
  network flows, including those denied by ACLs.
- If the `network.mgmt.dscp` config property is set, EVE sets the given DSCP value (using the
  iptables `mangle` table, `OUTPUT` chain) on TCP traffic generated by the device itself,
  leaving through management ports and destined to port 443 or to the controller port
  (from `/config/server`, 443 if not specified).
  Application traffic is not affected, because it is forwarded rather than locally generated.
  Explicit proxies (manual, PAC or WPAD) are not supported: EVE connects to the proxy port
  rather than the controller port, so the traffic is not marked unless the proxy listens on
  one of the ports above, and the proxy's own connection to the controller is never marked.
  Transparent proxies are not affected.
- By default, DHCP servers of local network instances grant leases to applications with /32
  IP addresses, even if the actual subnet is larger and with more than just one IP. This is
  accompanied by a link-local route for the actual subnet and is used to force routing even in
  situations where traffic could be just forwarded. EVE does this for the ACL and flow logging
  purposes, see [APP-CONNECTIVITY.md](APP-CONNECTIVITY.md), section "Local Network Instance".
- [dhcpcd](https://wiki.archlinux.org/title/dhcpcd) is not only used to get IP address for
  a network adapter via DHCP, but also to assign user-configured static IP
- [dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html) is used not only as a DNS server for local
  network instances, but also as a DHCP server

The process of configuring the data-plane and all its components is split between
3 EVE microservices:

- [NIM](../pkg/pillar/docs/nim.md) takes care of everything related to device connectivity
  (network adapters, `dhcpcd`, network config testing & fallback procedure)
- [zedrouter](../pkg/pillar/docs/zedrouter.md) deploys network instances and ensures connectivity
  for applications
- [wwan](../pkg/wwan/README.md) runs `ModemManager` and EVE's `mmagent` wrapper to establish
  and manage cellular connectivity

Diagram below depicts all the components of the data-plane and how they all fit together.
Also shown is the separation of the management plane between EVE microservices.

![networking-impl](./images/eve-networking-impl.png)

To dive deeper into the EVE networking, including the implementation details, see the next section
for further directions.

## Where to go next

- [More information about device connectivity](DEVICE-CONNECTIVITY.md)
- [More information about application connectivity](APP-CONNECTIVITY.md)
- [Access-control for applications](NETWORK-ACLS.md)
- [Wireless connectivity](WIRELESS.md)
- [Metadata (incl. network info) exposed to applications](ECO-METADATA.md)
- [Cost-aware Kubernetes/containerd downloads (HV=k)](EVE-K-COST-AWARE-CONTAINERD.md)
- [Connecting native Kubernetes workloads to Network Instances (HV=k)](EVE-K-NETWORK-INSTANCES.md)
- Developer's deep-dive into EVE networking-related microservices:
  - [NIM](../pkg/pillar/docs/nim.md)
  - [zedrouter](../pkg/pillar/docs/zedrouter.md)
  - [wwan](../pkg/wwan/README.md)
