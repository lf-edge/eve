# EVE HV=k

## Building

Set `HV=k` during make

```bash
make HV=k ZARCH=amd64 clean pkgs eve
```

## Installation

Installation of `HV=k` eve is installed from an `installer-raw` image in a similar method as
`HV=kvm` eve is, there are a few details:

"eve-k" supports ext4 and zfs vaults.  Default installation uses ext4 on a single disk.
To use a zfs vault specify the config grub parameter `eve_install_zfs_with_raid_level`
with the requested raid level or use multiple persist disk with `eve_persist_disk`
which will use zfs automatically.

## PCIe ACS / IOMMU groups

Unlike the default EVE boot path, EVE-K boots without the `pcie_acs_override`
kernel option. IOMMU groups therefore reflect the platform's actual ACS
topology, and PCI passthrough configurations cannot rely on the override to
split a shared group. See [HYPERVISORS.md](./HYPERVISORS.md#acs-override-on-the-kernel-command-line)
for the full discussion.

## Modes

EVE-API controller config will define a mode
[`EdgeNodeCluster.cluster_type`](https://github.com/lf-edge/eve-api/blob/2d9b92e761a24f5def0dfe2dcfea363e95efcfdf/proto/config/edge_node_cluster.proto#L42)
for EVE-k's k3s instance running in the kube service container.

- CLUSTER_TYPE_K3S_BASE : Only k3s + multus installed. Enables native Kubernetes
  orchestration of user workloads (controller-supplied registration manifest +
  kube-vip load balancer). Being phased out; prefer the opt-in flag below.
- CLUSTER_TYPE_REPLICATED_STORAGE : (k3s + multus) and kubevirt, cdi, longhorn.

`EdgeNodeCluster.enable_native_k8s_orchestration` is an opt-in boolean valid only on a
`CLUSTER_TYPE_REPLICATED_STORAGE` cluster. When set, EVE additionally enables the
native Kubernetes orchestration behaviors of `CLUSTER_TYPE_K3S_BASE` (registration
manifest + kube-vip load balancer) while keeping the full replicated-storage stack
(kubevirt, cdi, longhorn) installed — unlike `CLUSTER_TYPE_K3S_BASE`, those components
are NOT removed.

## k3s Config

Config for k3s uses the standard layout of a base `/etc/rancher/k3s/config.yaml` with
additional layers applied from `/etc/rancher/k3s/config.yaml.d` detailed
in [k3s-configuration-file](https://docs.k3s.io/installation/configuration#configuration-file).

Base config in config.yaml contains all static config applicable to every cluster mode (ENC, BaseK3s).
Additional layers provide dynamic config provided from the controller such as:

- node name in `/etc/rancher/k3s/config.yaml.d/00-nodename.yaml`
- cluster config in `/etc/rancher/k3s/config.yaml.d/01-clusterconfig.yaml`
- user override config in `/etc/rancher/k3s/config.yaml.d/99-k3s-config-user-overrides.yaml`

### User Override Config

To set additional k3s configuration parameters or override default options, the EVE-OS config property
`k3s.config.override` is available which accepts a base64 encoded yaml string which is written to
`/persist/vault/k3s-user-override.yaml` by pillar/zedkube.  The kube container monitors this file contents
and synchronizes it with `/etc/rancher/k3s/config.yaml.d/99-k3s-config-user-overrides.yaml`.  Upon any recognized
changes, kube will terminate k3s processes and restart it to apply the config.

To override previously set config it is required to follow the k3s config merge rules defined in
[k3s-config-value-merging](https://docs.k3s.io/installation/configuration#value-merge-behavior).

The base config disables k3s's servicelb and Traefik, and kube-init's
`03-enc-disable-local-path.yaml` disables local-storage with `disable+:`. A
drop-in that sets a bare `disable:` replaces the whole list and re-enables
servicelb, which then exposes Traefik on ports 80 and 443 of every node address.

Nodes that ran servicelb and Traefik before they were disabled (every node
before 16.12.0; single-node and replicated-storage nodes until 17.7.0) keep
what they created: servicelb's `svclb-*` DaemonSets, whose pods every node now
rejects with `SysctlForbidden`, and the `kube-system/traefik` LoadBalancer
Service. Nothing in k3s removes them once servicelb is off, so kube-init does,
from its health check after each k3s start until a pass finds nothing left to
do. It deletes the DaemonSets carrying servicelb's
`svccontroller.k3s.cattle.io/svcname` label and the Traefik Service of the
packaged chart, and releases the Service's
`service.kubernetes.io/load-balancer-cleanup` finalizer if it is still stuck
two minutes after deletion. It leaves them alone while any Ready node's kubelet
allows `net.ipv4.ip_forward`, which k3s sets only while servicelb is enabled,
for example on a node running an older EVE or a `k3s.config.override` that
re-enables servicelb. It also leaves the Service alone while a `traefik`
HelmChart or Helm release record owns it.

## Network Exposure

EVE's firewall drops unsolicited input on uplink ports. In a cluster it admits
the following on the cluster interface, TCP only to the node's cluster IP:

| Port | Service | Protection |
| --- | --- | --- |
| 6443/tcp | k3s API server | TLS; requests without credentials get 401 |
| 10250/tcp | kubelet | TLS; requests without credentials get 401 |
| 2379-2380/tcp | etcd client and peer | TLS with a required client certificate |
| 12346/tcp | zedkube cluster-status server | TLS 1.3 and a bearer token, both derived from the cluster join token (see [zedkube.md](../pkg/pillar/docs/zedkube.md)) |
| 8472/udp | flannel VXLAN | none; accepted on the cluster interface for any destination address |

The VXLAN overlay carries pod-to-pod traffic
unencrypted and unauthenticated, so the cluster network must be trusted. When
the Authorized Cluster Endpoint is enabled, 6443 is also admitted on every
interface. SSH (22/tcp) is open only when `debug.enable.ssh` is set, and then
accepts public-key login only. The App-Tracker listens in plain HTTP on
`127.0.0.1:12346`, reachable only from the node itself.

`TestThreeNodesPortScan` (`evetest/tests/cluster/portscan_test.go`) scans every
TCP and UDP port of each node's management address and cluster IP, and checks
this list. nmap does not report the VXLAN port as open, since VXLAN sends no reply.

## Upgrades

Upgrades of `HV=k` EVE-OS are supported through the existing interfaces.

Upgrading a device from another `HV=` type to `HV=k` is supported with app
volumes in place as long as the conversion does not shrink `/persist`: a
conversion that grows `/persist` into free space, or that finds the large
geometry already in place, leaves the volumes where they are and carries them
across (see below). A conversion that has to shrink `/persist` is refused while
the controller has any volume configured for the device or volumemgr still
reports one — an app deleted shortly beforehand keeps the update refused until
its volume has finished being purged. Content trees and blobs already on
`/persist` are carried across the flavor change and reused rather than
re-downloaded. A device that is not receiving configuration cannot establish its
volume set, and is refused for that reason.

The new rootfs must also fit the device's existing IMGA/IMGB partition, which
an installation predating EVE 17.0.0 is unlikely to satisfy. Converting such a
device additionally needs the boot-disk repartition.

On a device whose `/persist` is ZFS, the vault carried over from the old flavor
is a filesystem dataset, which `HV=k` cannot use; the first `HV=k` boot
migrates it to the zvol layout, and declines when the pool has too little free
space to stage the copy. See [vaultmgr.md](../pkg/pillar/docs/vaultmgr.md).

Upgrading from `HV=k` to another `HV=` type is not supported: a vault migrated
to the `HV=k` zvol layout has no path back to a filesystem dataset the other
flavors can read once the conversion is committed. Before that, the automatic
fallback described below restores the old vault.

### Kubernetes component upgrades

An EVE upgrade can carry newer versions of the cluster components the kube
container manages: Multus, KubeVirt, CDI and Longhorn. kube-init upgrades them
in that order in one pass, once the new image is committed.

Each image carries a kube version number, and each node records the number of
the last pass it completed in `/var/lib/applied-kube-version` inside the kube
container. The pass runs only when the image's number is higher than the
node's. A component version changed without raising the number is therefore
never applied, and booting an older image never downgrades anything. The pass
only runs on devices with replicated cluster storage, or with no cluster
configuration at all.

The pass changes the components only on a node whose new EVE partition is
committed. A node that falls back to the other partition during its test
window therefore never leaves them half upgraded, which the other partition
could not undo.

In a cluster the pass waits until every node runs the new image and has
committed it, so no node runs an older image against newer components, and no
fallback can leave a node behind them. Each node marks its own Node object with
the annotation `eve.lfedge.org/committed-release`, set to the EVE release it
has committed, and clears it while its image is under test. The first node to
find every node marked claims the pass, with the ConfigMap
`eve-kube-component-pass` in `kube-system`, runs it, and deletes the ConfigMap
once the components are upgraded. That is usually the last node to commit. The
other nodes defer the pass. Once the claim is gone and every component is at
its target version, they record the new number. A claim whose node was removed
from the cluster is taken over by another node; until then the other nodes
report the pass as waiting for it.

While the pass runs, kube-init is in the state `WAIT_UPGRADE`, before
`RUNNING`. `eve exec kube k3s-status` shows it, as does the
`eve.lfedge.org/kube-init-state` annotation on the Node object. Until the pass
ends:

- volumes are not created or prepared and app VMs are not started on this
  node, and the descheduler does not bring apps back to it, on boot or
  periodically. The on-boot window for that starts when the pass ends.

Every step of the pass is bounded, so it always ends, in success, failure or
deferral. A pass is deferred while the node waits for its own commit, for the
other nodes to run the new image and commit it, or for the node holding the
claim. It is
also deferred when a component is not ready at its current version within 10
minutes, or the node stays cordoned for 10 minutes, before
anything is changed. It is also deferred when Longhorn was upgraded, by this
node or another, but its upgrade version check could not be restored yet, and
when the pass meets another error, such as the Kubernetes API not answering,
six times in a row, 5 seconds apart. A deferred pass lets the node carry on,
and the device does not
report itself as updating. Every 10 minutes kube-init asks whether the pass
could now get past those checks, and once it could, runs it again in
`WAIT_UPGRADE`, with volumes and apps held as above. A failed pass is not
retried by the same image. The node carries on with the components as they
are, the partition is committed, and the failure is reported in the device's
cluster update status. A later image with a higher kube version number runs
the pass again.

#### Timeline of a cluster upgrade

The controller upgrades a cluster one node at a time and moves to the next
node once the last one has committed its image. With three nodes upgraded in
the order dev3, dev2, dev1:

1. dev3 boots the new image, under test. kube-init briefly enters
   `WAIT_UPGRADE`, defers the pass and reaches `RUNNING` with the components
   as they are, and pillar starts volumes and apps as usual. If the image
   cannot reach the controller, nodeagent falls back to the other partition
   as on any EVE upgrade: nothing in the cluster has changed yet.
2. dev3 commits, and marks its Node. Every 10 minutes kube-init asks whether
   the pass can run, and defers it: dev2 and dev1 still run the old image.
3. dev2 boots the new image and commits, as dev3 did.
4. dev1 boots the new image, as dev3 did. Its test window and fallback are
   those of any EVE upgrade. dev2 and dev3 now defer the pass until dev1
   commits.
5. dev1 commits and marks its Node. The first node to check after that,
   usually dev1, claims the pass, enters `WAIT_UPGRADE`, which holds volumes
   and apps on that node, and upgrades Multus, KubeVirt, CDI and Longhorn in
   that order. Longhorn upgrades the engines of attached volumes live; that
   step is given up to 60 minutes. The other two stay in `RUNNING` and defer
   the pass, as claimed.
6. The claiming node deletes the claim, records the new kube version number
   and returns to `RUNNING`. The other two find every component at its target
   version on their next check, and each records the number too, in a brief
   `WAIT_UPGRADE`.

If the pass fails, the claiming node keeps the claim and reports the failure,
and the other nodes go on deferring the pass until a later image with a
higher kube version number.

The k3s binary is not part of the pass: kube-init compares it with the
image's on every boot, before `RUNNING`, so each node moves to the new k3s
version when it boots the new image, under test.

The pass used to run on the first node to boot the new image, during its test
window. A fallback could not undo it, and the nodes not upgraded yet ran the
older image, with its pillar, against the newer components for the rest of
the rollout. That pillar was never built or tested against them. In one
instance Longhorn from v1.11 on marks every disk of a node that runs no
longhorn-manager, such as the tie-breaker, not ready and unschedulable
([longhorn/longhorn#12406](https://github.com/longhorn/longhorn/issues/12406)).
The newer pillar leaves a disk whose scheduling is disabled out of the
storage health, but the older one counts it as degraded storage, so while a
node on the older image led the cluster report, the storage health stayed
degraded until the last node was upgraded. Running the pass once, after
every node has committed the new image, avoids both.

While the pass runs on one node, Longhorn keeps serving the volumes of the
other nodes, and their apps keep running and can be started there. Longhorn
needs no maintenance window for an upgrade and upgrades the engines of
attached volumes live, so these nodes are not held.

#### Longhorn

Longhorn supports upgrading by one minor version at a time and refuses
anything wider, and kube-init applies the same rule before it touches
anything: same major version, at most one minor version up, never down. A
wider upgrade is only attempted for an exact pair of versions listed as a
validated large step in
`pkg/kube/update-component/longhorn_upgrade.go`. For such a step
longhorn-manager is started without its own upgrade version check, and the
check is restored once every volume runs the new engine.

This build ships Longhorn v1.12.2 and upgrades to it only from v1.9.1, as a
validated large step. A node running any other Longhorn version is refused,
and its pass fails with the reason in its error.

Before applying a Longhorn upgrade kube-init requires that no volume is
faulted, that no Longhorn CRD still stores objects of an API version the
target no longer serves, that the node is not cordoned (the tie-breaker node
excepted), and, for a large step, that every engine image in use is at the
version being upgraded from. An upgrade that is refused for any of these
reasons fails the pass with the reason in its error, except a cordoned node,
which defers it.

The upgrade is complete when Longhorn reports the new version as installed and
every volume has been moved to the new engine image. Attached volumes are
upgraded live, one per node at a time, which is what makes this the longest
step: it is given 60 minutes.

In a cluster with a tie-breaker node, a Longhorn upgrade recreates the CSI
plugin DaemonSet and the CSI sidecar Deployments, which drops the node
selector and replica count the tie-breaker configuration gave them. kube-init
sets both again once the upgrade is complete. It leaves the engine-image
DaemonSets alone, because changing them restarts their pods while volumes are
attached, so the tie-breaker runs an engine-image pod for the new engine
image. No replica is placed on the tie-breaker either way: that is a setting
on its Longhorn node, which an upgrade keeps. A failure to set them again is
logged and does not fail the upgrade.

A volume created before the tie-breaker node was labelled has three replicas
instead of the two of `lh-sc-rep2`. The two storage nodes cannot hold them, so
the volume stays degraded, and Longhorn upgrades the engine of an attached
volume only while it is healthy. The replica count repair,
`longhornReplicaStep` in `pkg/kube/kube-init/update/longhornreplicas.go`,
fixes such volumes: on every poll of the wait for the Longhorn engines, in a
cluster with a tie-breaker node, it lowers every volume asking for more than
two replicas to two, for good. It runs only during a Longhorn upgrade, so a
cluster already at the target Longhorn version keeps such a volume as it is.

#### KubeVirt

KubeVirt supports upgrading from the latest patch of one minor version to the
latest patch of the next. A device cannot know which patch is the latest, so
kube-init allows patch upgrades within a minor version, and a minor version
upgrade only for an exact pair of versions listed in
`pkg/kube/update-component/kubevirt_upgrade.go`.

This build ships KubeVirt v1.8.4 and upgrades to it from v1.7.3 as a
validated pair. A node running any other v1.7 version is refused, and its
pass fails with the reason in its error. A device on 16.0, which runs
KubeVirt v1.6.0, must update to a 17.x release before it updates to this
build.

kube-init upgrades KubeVirt by applying the virt-operator manifest of the new
version. The KubeVirt CR sets no image tag, so the new operator rolls every
KubeVirt component out to its own version. The upgrade is complete when the
KubeVirt CR reports the new version as observed and its Available,
Progressing and Degraded conditions are True, False and False. During the
rollout Degraded is True with reason `UpdateInProgress`, which is expected.
Every node pulls the new images, so the step can take up to about 60
minutes: the upgrade waits up to 20 minutes for the new version to be
observed, and the ready check then gets 40 minutes.

Running VMs keep the virt-launcher of the old version until they restart.
On an EVE update every node reboots, so each VM gets the new virt-launcher
when its node does.

### Carrying app volumes from EVE-kvm

Every volume except container volumes becomes a Longhorn PVC on `HV=k`. When
volumemgr creates the PVC for a volume the device already had on EVE-kvm, it
fills it with the old volume's contents instead of creating it empty or
regenerating it from its image. Container volumes are rebuilt from the
containerd content, which the conversion keeps. Where the old contents come
from depends on the `/persist` filesystem:

| `/persist` | Encrypted volumes | Clear volumes |
|------------|-------------------|---------------|
| ext4 | files, moved on the first `HV=k` boot from `/persist/vault/volumes` (which Longhorn owns on `HV=k`) to `/persist/vault/volumes-kvm` | files, left in `/persist/clear/volumes` |
| ZFS | zvols, left in the old vault dataset, which the vault migration renames to `persist/vault.old` | zvols, left in `persist/clear/volumes` |

A volume is carried only when its PVC has the name the volume had on EVE-kvm,
that is, the same volume UUID and generation. A volume the controller changes
during the conversion gets a new, empty PVC.

The old volumes stay on `/persist` until the `HV=k` partition is committed,
because until then the device may still fall back to EVE-kvm. Once the partition
is committed, volumemgr removes each carried volume after its PVC reports
created. It also removes a carried volume that no configured volume has claimed
for `timer.gc.vdisk`. On ZFS it destroys `persist/vault.old` once its last zvol
is gone. Until then `/persist` holds each carried volume twice, once as the old
volume and once as its PVC.

### Falling back to EVE-kvm during the conversion

The `HV=k` image is booted in the `updating` partition state, and any reboot
before the partition is committed boots EVE-kvm again. That includes a power
failure during the test window (`timer.test.baseimage.update`) or before the
vault migration finishes. The fallback boot restores the EVE-kvm layout before
anything reads it:

- On ext4, upgradeconverter moves `/persist/vault/volumes-kvm` back to
  `/persist/vault/volumes`.
- On ZFS, vaultmgr handles each point the migration can be interrupted at:
  - Before the copy is complete, it discards the partial staging zvol. The
    vault was never touched.
  - Between the two renames of the swap, it renames `persist/vault.old`
    back to `persist/vault`.
  - After the swap, it destroys the migrated zvol vault and the etcd zvol,
    and renames `persist/vault.old` back to `persist/vault`, which brings the
    app-volume zvols back with it.

What EVE-k wrote in that window, PVC contents included, is discarded. The
application data is the EVE-kvm data from before the conversion. A retried
conversion starts over.

The fallback restores the layout only if the EVE-kvm image it boots contains
this handling. The fallback image is the release the device converted from.
That release must therefore include it before conversions are enabled.

Converting an in-field device to `HV=k` requires the larger EVE-k boot-disk
geometry, which older (small-partition) devices do not have. The boot-disk
repartition that enables such a conversion — and how it stays robust across
power outages — is described in [STORAGE-RESIZING.md](./STORAGE-RESIZING.md).

## Tie Breaker Node

### Overview

EVE clustering relies on k3s for app scheduling, deployment, and related infrastructural pods
which consume hardware resources on each node.  Additionally each node in a three node cluster
is an etcd master allowing for a single node to fail while two nodes always remain to keep quorum.
In a cluster where no tie-breaker node is set: all nodes can also schedule to handle I/O for a
replica copy of a cluster volume. The Tie Breaker feature is intended to allow for marking a
node as a 'tie-breaker' which disables all pod and volume workloads on this tie-breaker node
and limits its resource workload to only handling etcd quorum.

### Usage

Use a controller to configure a cluster which has EVE-API
config.EdgeNodeCluster.TieBreakerNodeId set to the uuid of a node in the cluster.

### Node labels

A cluster which contains a tie breaker node will receive a series of kubernetes node labels:

| Label Field | Label Value | Usage |
| ----------- | ----------- | ----- |
| tie-breaker-node | 'true' or 'false' | This label is used by pod, daemonset, and deployment nodeSelectors so that the kubernetes scheduler can appropriately schedule work on non-tie-breaker nodes. |
| tie-breaker-config-applied | '1' | on all nodes after all tie-breaker config has been applied to a cluster.  This is used to gate re-applying tie breaker config, or completing config after a node replacement. |

### Component Configuration

Tie Breaker Config applies config for the following kubernetes components:

1. CDI
2. Kubevirt
3. Longhorn

Each of the above components defines control plane components in kubernetes deployment or daemonset form.  In a cluster containing a tie breaker node all of those objects are patched with a nodeSelector to only schedule workloads onto non tie breaker nodes using the previously mentioned node labels. For KubeVirt and the CDI deployments that the CDI operator manages, the nodeSelector is set in the KubeVirt CR (`spec.workloads.nodePlacement`) and the CDI CR (`spec.infra`) instead, because their operators rewrite those objects. kube-init restores both before each component pass and on every health tick, so they persist across component upgrades.

### Volume replica scheduling

Volume replicas are blocked from scheduling onto a tie breaker node to decrease network resources and disk space needed on that node.  The changes which are set to enable this are:

1. New kubernetes Storage Class is defined with only 2 replicas, this storage class is named 'lh-sc-rep2'.
2. The Longhorn nodes.longhorn.io object with an identical name to the kubernetes node has the following parameters set: .spec.allowScheduling=false, .spec.evictionRequested=true, and those values are also defined on the disk defined in that object as well.

### Volumemgr changes

Volumemgr queries the kubernetes node objects to determine if a tie breaker node exists.  If found then all volume instances are created using the above mentioned storage class 'lh-sc-rep2' which ensures that all volumes only contain 2 replicas and schedule to only nodes not set as a tie breaker.

Volumemgr creates a cluster volume only once the tie breaker config is applied.
It reads the `tie-breaker-config-applied=1` label that kube-init puts on the
nodes once all of the tie breaker config is applied, and only on the node
carrying the tie breaker UUID from its EdgeNodeClusterConfig, so replacing a
storage node does not hold up volume creation. Until the label is there,
volumemgr reads it again about every 25 seconds, shows the reason as its unmet
condition, and creates the held volumes as soon as it sees the label. A single
node and a cluster without a tie breaker do not wait.

## 2-Node HA

A cluster of only two devices can survive the failure of either one of them
when the controller configures a witness, a lightweight etcd-only member that
casts the third etcd vote from one of the two devices instead of a third
device. See [EVE-K-2-NODE-HA.md](EVE-K-2-NODE-HA.md) for how it works, what
it requires and how each failure is handled.

## NVIDIA Device Plugin Configuration

On NVIDIA hardware EVE deploys the NVIDIA device plugin from
`pkg/kube/nvidia-container-runtime/nvidia-device-plugin.yml`. The DaemonSet
belongs to EVE and is replaced on every EVE upgrade, so do not patch it.
Configure the plugin through a ConfigMap instead (e.g. for
[GPU time-slicing](https://github.com/NVIDIA/k8s-device-plugin#shared-access-to-gpus)).

The plugin reads its config files from two ConfigMaps in `kube-system`:

- `nvidia-device-plugin-eve`: owned by EVE and replaced on upgrade. Provides the `default` config.
- `nvidia-device-plugin-config`: owned by the user and never touched by EVE. Optional.

Each key of the user ConfigMap is a plugin config file. A `default` key replaces
EVE's default on every node. Other keys are selected per node with the label
`nvidia.com/device-plugin.config=<key>`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: nvidia-device-plugin-config
  namespace: kube-system
data:
  default: |
    version: v1
  timeslice-4: |
    version: v1
    sharing:
      timeSlicing:
        failRequestsGreaterThanOne: true
        resources:
        - name: nvidia.com/gpu
          replicas: 4
```

```sh
kubectl label node <node> nvidia.com/device-plugin.config=timeslice-4 --overwrite
```

The ConfigMap can be applied with kubectl, a Helm chart or a GitOps tool. Since it
names a fixed object in `kube-system`, ship it from a release of its own rather
than from an application chart: uninstalling that release deletes it.

The plugin picks up a label change right away. kube-init restarts the plugin pods
when the content of either ConfigMap changes. Notes:

- The environment variables EVE sets on the plugin (driver root, device discovery,
  CDI hook path) take precedence over any config file. They cannot be overridden.
- A label naming a key that does not exist keeps the plugin pod from starting on that node.
- Time-slicing provides no memory or fault isolation between pods sharing a GPU.

## User Volumes - Default PVC Options

The available default storage classes will vary depending on the mode which eve-k is
running as.  All storage classes installed by EVE will place volumes in /persist/vault/volumes/... by default.

- Default single node 'First-Boot' Mode (No EdgeNodeCluster eve-api config): Longhorn and Local-Path
- EdgeNodeCluster with Replicated Storage (CLUSTER_TYPE_REPLICATED_STORAGE): Longhorn and Local-Path
- EdgeNodeCluster with Base Mode (CLUSTER_TYPE_K3S_BASE): Local-Path

## Longhorn Recurring Snapshots and Rebuild Performance

### How snapshots improve rebuild performance

When a Longhorn replica fails and later recovers with its on-disk data intact (e.g. after
a node power cycle), Longhorn can perform a **delta rebuild** — transferring only the blocks
that changed since the last common snapshot rather than copying the entire volume. For a
100 GiB volume with modest write rates, the difference between a delta rebuild and a full
rebuild is typically hours vs. minutes.

The delta rebuild path (`CheckAndReuseFailedReplica`) requires a shared snapshot baseline
between the failed replica and the currently-healthy ones. Without any snapshot, the baseline
falls back to volume creation time, which is equivalent to a full rebuild for any
long-running volume.

EVE-k automatically creates a Longhorn
[`RecurringJob`](https://longhorn.io/docs/1.12.2/snapshots-and-backups/scheduling-backups-and-snapshots/)
that snapshots all enrolled volumes on a configurable interval (default: daily). This caps
the maximum delta rebuild data at approximately one interval's worth of writes regardless
of volume age or size.

### Configuration

The snapshot interval is controlled by the EVE global config property:

| Property | Default | Range | Description |
| -------- | ------- | ----- | ----------- |
| `storage.longhorn.snapshot.cron` | `0 0 * * *` | - | Cron schedule for recurring snapshots. Empty string disables. Standard 5-field cron syntax. |

Changes take effect without a reboot: zedkube applies the update to the Longhorn
`RecurringJob` CRD within one `kubeCfgTimer` cycle.

### Volume enrollment

All EVE storage classes (`lh-sc-rep1`, `lh-sc-rep2`, `lh-sc-rep3`) include
`recurringJobSelector: '[{"name":"default","isGroup":true}]'`, so any PVC provisioned from
an EVE storage class is automatically enrolled in the default snapshot group. No manual
labeling is required for volumes created after cluster initialization.

To enroll an existing PVC that was provisioned before recurring jobs were configured, label
it directly:

```bash
kubectl patch pvc <pvc-name> -n eve-kube-app --type=merge \
  -p '{"metadata":{"labels":{"recurring-job-group.longhorn.io/default":"enabled"}}}'
```

### Custom recurring jobs (development / testing)

For testing or higher-frequency snapshots on specific volumes, create a custom RecurringJob
manually. The following example runs an hourly snapshot, retaining 24:

```yaml
apiVersion: longhorn.io/v1beta2
kind: RecurringJob
metadata:
  name: hourly-dev-snapshots
  namespace: longhorn-system
spec:
  cron: "0 * * * *"
  task: snapshot
  groups:
    - hourly-dev
  retain: 24
  concurrency: 2
```

Apply it:

```bash
kubectl apply -f hourly-dev-snapshot-job.yaml
```

Then enroll a specific PVC by adding the job label directly (bypassing the group):

```bash
kubectl patch pvc <pvc-name> -n eve-kube-app --type=merge \
  -p '{"metadata":{"labels":{"recurring-job.longhorn.io/hourly-dev-snapshots":"enabled"}}}'
```

Or enroll by group label if you want any PVC to pick it up:

```bash
kubectl patch pvc <pvc-name> -n eve-kube-app --type=merge \
  -p '{"metadata":{"labels":{"recurring-job-group.longhorn.io/hourly-dev":"enabled"}}}'
```

Verify snapshot activity:

```bash
# List snapshots for a volume
kubectl -n longhorn-system get snapshots.longhorn.io \
  -l longhornvolume=<volume-name> \
  --sort-by='.metadata.creationTimestamp'

# Check RecurringJob execution history
kubectl -n longhorn-system get recurringjob -o wide
```
