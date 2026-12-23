# Clustered eve nodes (aka zedkube)

## Overview

zedkube is a service in pillar/cmd/zedkube. The main purpose of the service is to interact with the kubernetes cluster in the container 'kube' and supply some of the pillar commands to the cluster, and relay some information from the cluster to the pillar. It handles some of the actions for the cluster which do not belong to 'volumemgr' or 'domainmgr' services.

## Components

### App VNC for remote console

For KubeVirt VMIs, unlike KVM where QEMU services the VNC port directly, the
EVE 'k' image must use `virtctl vnc --proxy-only` to bridge the KubeVirt
WebSocket protocol onto a local TCP port.

Two independent paths trigger this proxy:

| | **Remote Console** | **Edgeview VNC** |
| --- | --- | --- |
| Initiator | zedkube (`runAppVNC`) | edgeview (`setAndStartProxyTCP`) |
| Trigger | `AppInstanceConfig.RemoteConsole=true` | TCP command `appUUID:4822` |
| Client | Guacamole (controller UI) | edgeview TCP relay |
| `CallerPID` in file | absent | set to edgeview PID |
| Cleanup | zedkube on `RemoteConsole=false` | edgeview `cleanupEveKVNC()` |
| Crash recovery | port probe at next start | `monitor_caller_pid` in vnc-proxy.sh |

For full sequence diagrams, stale-file resolution flowcharts, and the conflict
matrix see [vnc-workflows.md](vnc-workflows.md).

#### Coordination file

Both paths signal the kube container through a single JSON file at
`/run/edgeview/VncParams/vmiVNC.run`:

```json
{
  "VMIName":   "ubuntu-vm-app-abc123xyz",
  "VNCPort":   5910,
  "AppUUID":   "b3e2f1a0-...",
  "CallerPID": 12345
}
```

`VMIName`, `VNCPort`, and `AppUUID` are set by both paths. `CallerPID` is set
only by edgeview and is the discriminator between the two session types: its
presence tells `monitor_caller_pid` which PID to watch for crashes, and its
absence marks a remote-console-owned file.

#### Remote Console flow (zedkube)

zedkube subscribes to `AppInstanceConfig` and calls `runAppVNC` on any
`RemoteConsole` change. On enable: `canClaimVNCFile` evicts stale files (dead
edgeview PID, idle port) and blocks on a live session; then writes the file
without `CallerPID`. On disable: removes the file, which causes the kube
container to kill virtctl.

#### Edgeview VNC flow (edgeview)

edgeview receives a TCP command for port 4822 with an AppUUID. It reads
`ENClusterAppStatus` for the VMI name and port, calls `removeStaleVNCFile`
(same eviction logic), writes the file with `CallerPID=os.Getpid()`, then
polls `/proc/net/tcp` for up to 30 s waiting for virtctl to start listening.
The kube container also starts `monitor_caller_pid` in the background to
handle edgeview crashes.

#### Kube container handler (`vnc-proxy.sh`)

- **`monitor_vnc_config()`** — inotifywait loop on the VncParams directory;
  calls `handle_vnc` on any file event
- **`handle_vnc()`** — parses JSON, launches `virtctl vnc <VMI> -n
  eve-kube-app --port <VNCPort> --proxy-only` with up to 5 retries; aborts
  if the file disappears mid-retry; starts `monitor_caller_pid` immediately
  when `CallerPID` is present
- **`monitor_caller_pid()`** — edgeview sessions only; polls every 5 s and
  kills virtctl + removes the file if the edgeview PID is gone or reused

#### ENClusterAppStatus VMI fields

`ENClusterAppStatus` exposes VMI-specific fields populated by zedkube from
the virt-launcher pod:

- **VMIName** — actual KubeVirt VMI name used by virtctl
- **VNCPort** — 5900 + VncDisplay offset
- **AppIsVMI** — distinguishes VMI apps from Pod-only apps

### Cluster Status

The EVE 'k'' image supports either running in kubernetes with single node or with cluster mode (at least 3 nodes). In single-node mode, there is no change to the EVE API from the controller with EVE devices. In the cluster mode, controller will send 'EdgeNodeClusterConfig' to the device, and being published in 'zedagent' and zedkube subscribe to that, then it will publish the 'EdgeNodeClusterStatus'. The container 'kube' will monitor the 'EdgeNodeClusterStatus' for cluster mode changes. zedkube will subscribe also to the deviceNetworkStatus from 'nim' and make sure the cluster prefix is ready for the kubernetes.

### Collect App Container Logs

A timer job is used to search through the AppInstanceConfig subscription list, and if the application is a native container, without a VM shim layer, it searches the pods with the application name, and use the kubernetes pods 'GetLogs' API to acquire the logs since last query. It then makes the log entry with App UUID, container name and timestamp, so the newlogd will pick this up for the app log collection.

### Publish Cluster Application Status

zedkube periodically query all the PODs running on this device and report each of the applications in AppInstanceConfig. The main purpose of this status is for application migration handling. We may have the App which sets the Designated Node ID to itself, and the application may moved onto another node; or we are the node which does not match the App's Designated Node ID, but it appears to be scheduled on this node. The 'zedmanager' listens on this ENClusterAppStatus, and makes the decision for the 'effective' activate flag of the application.

In VMI case, there will always be a POD having the name with prefix 'virt-launcher-', we only use this to determine the migration status of the VMI.

### Cluster Status Server

In the Kubernetes cluster mode with multiple HA servers, when it starts up, it needs to join the cluster by specifying the 'bootstrap' server IP address. Even if the IP address is there, sometimes the 'bootstrap' node is still in single-node mode or it has not been converted into the cluster server yet. This will create problem for the joining server, and will later have conflicts with the status and certificates or tokens. To handle this server joining, zedkube is responsible for reporting it's cluster status through HTTPS service. Each of the cluster servers will have a HTTPS service on the cluster interface with port number '12346' using URL /status. It will report status of 'cluster' if the node has the property of 'master' and 'etcd'. The new joining server node or agent node will not move forward for starting the kubernetes node unless the query returns 'cluster' status over the cluster network. The 'ClusterStatus' port is explicitly allowed on EVE firewall.

The service accepts only TLS 1.3 and only requests carrying a bearer token. Every node derives the token, and the server's self-signed certificate, from the cluster join token with HKDF-SHA256, so peers authenticate each other without distributing keys: kube-init on a joining node and zedkube on the other nodes pin the derived certificate (server name `cluster-status.zedkube.eve`) and send the token. The same listener serves `/app/` to other nodes for the App-Tracker below.

### App Ethernet Passthrough

When the application uses passthrough on ethernet ports, zedkube creates a special NAD, Network Attachment Definition, for the direct connection, uses the name 'host-eth1' for example. It creates the NAD to the kubernetes cluster, and in the case of native container applications, the domainmgr will use this NAD when setup the application configure to kubernetes.

### Kubernetes Stats Collection

This collection is specific for the kubernetes status and stats. Although EVE has the device info, domain status, etc, but kubernetes has a different sets of 'nodes', 'pods', 'vmis', cluster storage stats, etc. This will be reported by zedkube through 'KubeClusterInfo' publication. It will also have some simple non-EVE App related POD status.

## Applications under Kubevirt Mode

### Handle Domain Apps Status in domainmgr

When the application is launched and managed in KubeVirt mode, the Kubernetes cluster is provisioned for this application, being a VMI (Virtual Machine Instance) replicaSet object or a Pod replicaSet object. It uses a declarative approach to manage the desired state of the applications. The configurations are saved in the Kubernetes database for the Kubernetes controller to use to ensure the objects eventually achieve the correct state if possible. Any particular VMI/Pod state of a domain may not be in working condition at the time when EVE domainmgr checks.

`hypervisor/kubevirt.go`'s `Info` reports back to domainmgr on every poll. It is the only place that decides `DomainId` and `SwState` for a kube app, and every downstream consumer - `doInactivate`'s teardown gates, `doCleanup`'s success test, `verifyStatus` - trusts what it returns without re-deriving anything itself. The contract:

> **`DomainId` is zero if and only if the VMIRS (or, for a NOHYPER app, its plain container ReplicaSet) is confirmed absent.** It is never zero merely because the answer is unknown or unattributable.

`Info` confirms existence directly with a `Get` on the object by name, rather than inferring it from where a replica happens to be running:

| Situation | `DomainId` | `SwState` |
| --- | --- | --- |
| object found, a replica is running on this node | derived from the object's UID | `RUNNING` (or whatever its mapped phase is) |
| object found, no replica attributable to any node yet (mid-restart, mid-failover) | derived from the object's UID | `SCHEDULING` |
| object found, replica reports an unmapped phase | derived from the object's UID | `SCHEDULING` (escalates to `HALTING` only after 30+ minutes stuck unmapped) |
| object found, running on a *different* node | derived from the object's UID | `UNKNOWN` (deliberately not `SCHEDULING` - see below) |
| **object confirmed absent (`Get` -> `NotFound`)** | **`0`** | `HALTED` |
| existence could not be confirmed (API unreachable, or any other error) | the caller's last-known `DomainId`, unchanged | `UNKNOWN` |

The "running on a different node" row is deliberately not `SCHEDULING`: that would send domainmgr's rescheduling logic into a path that expects a boot in progress, and an app that is healthy on another node would report `BOOTING` forever. The id changing from 0 to a real, derived value is the fix that row needs; the `SwState` itself is left as `UNKNOWN`, matching what a generic id-only change already does downstream.

The derived, non-zero id (`workloadID` in `hypervisor/kubevirt.go`) is an FNV-1a hash of the object's `metadata.uid`, falling back to hashing its Kubernetes name before the object exists (there is no UID to read yet between `Create` and `Start`). It plays the same role kvm gives a qemu pid - a `DomainId` change signals a new generation - but it is never used as a cross-app key, so a hash collision between two different apps' ids is harmless.

### Naming, purge generations, and why they collide

Every kube app object - the VMIRS (or plain ReplicaSet, for a NOHYPER app), and its virt-launcher/app pods - is named `<display-name>-<uuid5>-<purge-counter>` (`base.GetAppKubeNameWithPurge`), where `<uuid5>` is the first 5 characters of the app's UUID and `<purge-counter>` is the sum of the controller's purge and local-purge counters. The counter is embedded in the name specifically so that a purge's old and new generations never collide on the object name in the Kubernetes API - without it, a new VMIRS could not be created while the old one, even if already deleted, was still terminating.

The object *name* is therefore unique per generation, but almost everything a generation configures is derived deterministically from the app's config and is **not** generation-scoped: MAC addresses, the RWO disk backing the VM, and pod interface (veth) names are all the same across every generation of the same app. Two generations that are ever briefly both alive - even just the old one's pod still tearing down while the new one's pod comes up - collide on all of these, which is what produces failures like `cannot set "eve-bridge" interface name to "podif2": interface name already exists`. This is why a purge must never let two generations exist at once, and why confirming a deleted generation is *actually* gone (not just its own object, but its pods) has to happen before the next generation is created, not just before the next generation is deleted.

### The stale-generation sweep

`Setup`/`Start` run an unconditional sweep before creating each app's object:

1. List every VMIRS (or plain ReplicaSet) in the cluster and filter to this app's, by the `App-Domain-Name` label prefix (`<uuid>.`) on the VMIRS's `Spec.Selector.MatchLabels` (a plain ReplicaSet carries the same label directly on `ObjectMeta.Labels`, since its own selector has nothing UUID-scoped to filter on).
2. Select every generation whose trailing purge-counter suffix is strictly less than the one about to be created. Name inequality, not label or version comparison, is what matters here: a non-purge config edit bumps the config version embedded in the label without renaming the object, so a version-only rule would misclassify the current generation as stale.
3. Delete each stale generation, then confirm it is actually gone - the object *and* any of its pods - before moving on. Deleting the object returns quickly, but Kubernetes' garbage collection of the pod it owns is asynchronous and can take tens of seconds; proceeding to create the next generation as soon as the object itself is gone is exactly the race described above.
4. Only once every stale generation is confirmed gone does `Start` create the new one. If confirming absence times out, `Start` fails outright rather than risk creating a second generation alongside one that might still exist.

Running this sweep unconditionally, on every `Start`, matters specifically for a reboot mid-purge: `/run` is tmpfs, so a reboot drops domainmgr's own state, and zedmanager's purge bookkeeping lives in `/persist` and is keyed by a counter, not by "does an old generation still exist" - a purge that was in progress across a reboot is not always re-detected as a purge on the next boot. The sweep doesn't depend on detecting a purge at all: it just enumerates what actually exists in the cluster and reconciles against the counter it is about to create, every time.

The sweep does not touch the stale generation's PVC. It reconciles VMIRS/ReplicaSet objects and their pods only, so a disk left behind by a stale generation is not reclaimed by this mechanism at all; that gap is still open.

### Why the sweep alone does not guarantee a stuck purge recovers

The sweep only runs when `Start` is actually called for the app - it is not a periodic or independently-triggered check. If zedmanager itself never gets far enough to ask domainmgr to bring the app back up, `Start` is never invoked and the sweep never gets a chance to run, no matter how correct it is on its own terms.

This is not hypothetical: a purge issued while the device is off can leave zedmanager (`cmd/zedmanager/updatestatus.go`) waiting indefinitely on a `VolumeRefStatus` deletion from volumemgr that confirms a stale volume reference is gone, before it will move on to requesting the new generation's volume. If volumemgr's own state for that reference was also wiped by the same reboot, and it never gets asked about that reference again this boot, no such deletion will ever arrive - zedmanager stays parked in its purge-download phase forever, and `domainmgr`'s `Start` for the new generation is never called. `doInstall` now checks whether volumemgr has any live status for the stale reference at all before deciding to wait on it, and drops it immediately if not, so this no longer depends on an event that might never come. The two fixes are complementary: this one gets zedmanager to actually call `Start` again after a stalled removal; the sweep is what makes that `Start` safe once it happens.

## External Boot Image Migration

### Background

A container application in KubeVirt mode runs as a "container shim VMI": a
`VirtualMachineInstanceReplicaSet` (VMIRS) whose `Firmware.KernelBoot.Container`
points at the `eve-external-boot-image`, which supplies the kernel and initrd
for the guest. kube-init builds that image in the k3s containerd store from the
running rootfs's `/boot/kernel` and the `runx-initrd` in pillar's rootfs, once per EVE release,
and it is never pulled from a registry — the pod spec uses `ImagePullPolicy: PullNever`, so the
tag must already exist locally.

Historically each VMIRS embedded the *versioned* tag
(`eve-external-boot-image:<eve-version>`, read from `/run/eve-release` at VMIRS
creation). On a baseOS upgrade this broke: `cluster-init.sh` imports the new
version and `cleanup_old_external_boot_images` deletes the previous version's
tag. The VMIRS survives in etcd across the reboot, still referencing the deleted
tag; `domainmgr`'s `Start()` sees `IsAlreadyExists` and leaves it unchanged. Any
new virt-launcher pod (restart, failover, or failback) then fails permanently
with `ErrImageNeverPull`.

### Fix: stable `:latest` tag + one-time migration

The image lifecycle (versioned tags) is decoupled from the VMIRS reference
(stable tag):

- `cluster-init.sh` tags each imported image as both `:<eve-version>` **and**
  `:latest` (with `ctr image tag --force`, since `:latest` already exists from
  the previous version — the image store is persistent under
  `/persist/vault/containerd`), and excludes `:latest` from cleanup.
- `hypervisor/kubevirt.go` (`CreateReplicaVMIConfig`) references `:latest`, so
  newly created VMIRSes never embed a version-specific tag.
- `zedkube`'s `bootImgMigrator` (`bootimgmigrate.go`) patches VMIRSes created by
  older EVE that still hold a versioned tag.

### `bootImgMigrator` state machine

Driven once per `kubeCfgTimer` tick (60s) from the zedkube event loop until it
reaches `Done`, after which the loop skips it (`isDone()`).

| State | Behaviour |
| --- | --- |
| `WaitReady` | Poll — independently, in any order — until `eve-external-boot-image:latest` is present in k3s containerd **and** the KubeVirt CR reports `Available`. Also requires `nodeName` (from `EdgeNodeInfo`) to be known; advancing with an empty `nodeName` would skip every VMIRS. Each condition is cached once true. |
| `Migrate` | List VMIRSes and patch (JSON merge patch) those whose `kubernetes.io/hostname` node affinity matches this node and whose boot image is still a versioned tag, setting it to `:latest`; then force-delete any of their VMIs still running a versioned tag so the ReplicaSet recreates them from the patched template (patching a VMIRS template does **not** roll its existing VMIs). Retried until no local VMIRS template and no local VMI reference a versioned tag. |
| `Done` | Terminal; nothing left to do. |

Once both readiness conditions are met, `step()` collapses
`WaitReady → Migrate → Done` within a single tick rather than one transition per
tick, to minimise the race window described below.

### Node scoping and the descheduler race

The migration is scoped to VMIRSes whose affinity names the local node. The
affinity encodes the app's *designated node* (see [failover.md](failover.md)),
and the descheduler only pulls an app back to its designated node — so the node
running this migrator is exactly the node onto which its matching VMIRSes will be
(re)scheduled, and the node that holds the freshly imported `:latest`. Patching
another node's VMIRS would be unsafe mid-upgrade, since that node may not yet
have imported `:latest`.

This migration races the descheduler. In a rolling upgrade the just-upgraded
designated node can evict an app from a surviving node and reschedule it here
before the VMIRS is patched; the new pod then hits `ErrImageNeverPull`. The
`Migrate` step recovers this deterministically: after patching a VMIRS it also
force-deletes that VMIRS's VMIs still on a versioned tag, so the ReplicaSet
recreates them from the `:latest` template. Patching the template alone is not
enough — KubeVirt keeps an existing VMI on the template it was created from, so
the stale VMI must be deleted for the new image to take effect.

This replaces an earlier design that relied on `checkStuckPendingVMI`
(`pendingvmi.go`) to force-delete the stuck VMI. That backstop is unreliable
here: its force-delete budget (`pendingVMIMaxDeletes`) can be exhausted
recreating old-tag VMIs while the migrator is still in `WaitReady` waiting for
KubeVirt to report `Available`, after which the counter never resets (the VMI
never reaches `Running`) and the app stays wedged indefinitely. Note also that
`ErrImageNeverPull` is not in `podHasContainerError`'s reason set; that path
caught the stuck pod only via the `PodPending`-phase branch of
`virtLauncherPodIsActiveOnNode`. `checkStuckPendingVMI` remains a general
backstop for stuck VMIs, but the boot-image migration no longer depends on it.

## Kubernetes Node Draining

### Description

As a part of the EVE 'k' image we have multiple cluster nodes each hosting app workloads and volume replicas.
zedkube implements defer for eve mgmt config operations which will result in unavailability of storage
replicas until the cluster volume is not running on a single replica.  This defer is implemented
through cordoning, uncordoning, and draining of clustered eve-os nodes.

Any given node could be hosting one or more longhorn volume replicas and thus could be the rebuild source for other node replicas.
A drain operation should be performed before any Node Operation / Node Command which can cause an extended outage of a node such as a reboot, shutdown, reset.
kubenodeop handles NodeDrainRequest objects which zedkube subscribes to, initiates the drain, and publishes NodeDrainStatus objects.

An example:

1. Node 1 outage and recovers.
1. Before volumes complete rebuilding on node 1 there is a node 2 outage and recovery.
1. Volumes begin rebuilding replicas on nodes 1 and 2. Only available rebuild source is on node 3.
1. User initiated request to reboot/shutdown/update eve-os on node 3.
1. That config request is set to defer until replicas are rebuilt on the other nodes.

At a high level the eve-side workflow looks like this:

1. eve config received requesting reboot/shutdown/baseos-image-change to node 1
1. drain requested for node 1
1. zedkube cordons node 1 so that new workloads are blocked from scheduling on that node.
1. zedkube initiates a kubernetes drain of that node removing workloads
1. As a part of drain, PDB (Pod Disruption Budget) at longhorn level determines local replica is the last online one.
1. Drain waits for volume replicas to rebuild across the cluster.
1. Drain completes and NodeDrainStatus message sent to continue original config request.
1. On the next boot event zedkube nodeOnBootHealthStatusWatcher() waits until the local kubernetes node comes online/ready for the first time on each boot event and uncordons it, allowing workloads to be scheduled.

Note: For eve baseos image updates this path waits until a new baseos image is fully available locally (LOADED or INSTALLED) and activated before beginning drain.

### kubeapi

1. `kubeapi.GetNodeDrainStatus()` to determine if system supports drain
   - HV!=kubevirt: NOTSUPPORTED
   - HV=kubevirt will return:
      - NOTSUPPORTED if in single node.
      - NOTREQUESTED if in cluster mode
1. `kubeapi.RequestNodeDrain()` to begin a drain

### Drain PubSub setup (node reboot/shutdown)

1. zedagent/handlenodedrain.go:`initNodeDrainPubSub()`
   - subscribes to NodeDrainStatus from zedkube
   - creates publication of NodeDrainRequest
1. nodeagent/handlenodedrain.go:`initNodeDrainPubSub()`
   - subscribe to NodeDrainStatus from zedkube

### Drain Request path (node reboot/shutdown)

1. zedagent/parseconfig.go:`scheduleDeviceOperation()`
   - If `shouldDeferForNodeDrain()` is true
      - Set Reboot or shutdown cmd deferred state in zedagentContext
1. zedagent/handlenodedrain.go:`shouldDeferForNodeDrain()`
   - NodeDrainStatus == (NOTREQUESTED || FAILEDCORDON || FAILEDDRAIN):
      - Drain is requested via `kubeapi.RequestNodeDrain()`
      - return Defer
   - NodeDrainStatus == (UNKNOWN || NOTSUPPORTED || COMPLETE )
      - return !Defer
   - NodeDrainStatus == (REQUESTED || STARTING || CORDONED || DRAINRETRYING ):
      - return Defer

### Drain Status Handler (node reboot/shutdown)

1. zedagent/handlenodedrain.go:`handleNodeDrainStatusImpl()`
   - NodeDrainStatus = FAILEDCORDON or FAILEDDRAIN
      - Unpublish NodeDrainRequest
1. nodeagent/handlenodedrain.go:`handleNodeDrainStatusImplNA()`
   - NodeDrainStatus >= REQUESTED and < COMPLETE
      - republish nodeagentstatus with drainInProgress set
   - NodeDrainStatus == COMPLETE
      - republish nodeagentstatus with drainInProgress cleared
1. zedagent/zedagent.go:`handleNodeAgentStatusImpl()`
   - If there is:
      - a deferred device op
      - nodeagent configctx reports drain complete
   - Then process deferred reboot/shutdown

### Drain PubSub setup (node eveimage-update)

1. baseosmgr/handlenodedrain.go:`initNodeDrainPubSub()`
   - subscribe to NodeDrainStatus from zedkube
   - setup publication to NodeDrainRequest

### Drain Request path (node eveimage-update)

1. baseosmgr/handlebaseos.go:`baseOsHandleStatusUpdateUUID()`
   - If BaseOs download complete (LOADING||LOADED||INSTALLED), not currently Activated, and new config requested it Activated
      - Check `shouldDeferForNodeDrain()`, if defer requested return as Completion will later will complete this BaseOsStatusUpdate.
1. baseosmgr/handlenodedrain.go:`shouldDeferForNodeDrain()`
   - NodeDrainStatus == (NOTREQUESTED || FAILEDCORDON || FAILEDDRAIN):
      - save BaseOsId in baseOsMgrContext.deferredBaseOsID
      - Drain is requested via `kubeapi.RequestNodeDrain()`
      - return Defer
   - NodeDrainStatus == (UNKNOWN || NOTSUPPORTED || COMPLETE )
      - return !Defer
   - NodeDrainStatus == (REQUESTED || STARTING || CORDONED || DRAINRETRYING ):
      - return Defer

### Drain Status Handler (node eve-image update)

1. baseosmgr/handlenodedrain.go:`handleNodeDrainStatusImpl()`
   - NodeDrainStatus == FAILEDCORDON or FAILEDDRAIN:
      - Unpublish NodeDrainRequest
   - NodeDrainStatus == COMPLETE:
      - Complete deferred baseOsMgrContext.deferredBaseOsID to `baseOsHandleStatusUpdateUUID()`

### General DrainRequest Processing

1. zedkube/zedkube.go:Run()
   - sub to NodeDrainRequest from zedagent and baseosmgr
   - new publication of NodeDrainStatus
   - Init NodeDrainStatus to NOTSUPPORTED
1. zedkube/zedkube.go:`handleEdgeNodeClusterConfigImpl()`
   - System switching to cluster membership: NodeDrainStatus -> NOTREQUESTED
1. zedkube/zedkube.go:`handleEdgeNodeClusterConfigDelete()`
   - System switching to single node: NodeDrainStatus -> NOTSUPPORTED
1. zedkube/handlenodedrain.go:`handleNodeDrainRequestImpl()`
   - NodeDrainStatus -> REQUESTED
1. zedkube/kubenodeop.go:`cordonAndDrainNode()`
   - NodeDrainStatus -> STARTING
   - Retry Cordon up to 10 times (in case k8s api states object changed)
      - when retries exhausted: NodeDrainStatus -> FAILEDCORDON
   - NodeDrainStatus -> CORDONED
   - If all other nodes were cordoned around the time of the drain request, the whole cluster is being
     drained at once and evicting pods is futile: NodeDrainStatus -> COMPLETE. A node cordoned earlier is
     still busy with its own reboot or update and does not count. The tie-breaker node is always cordoned,
     so its cordon time is ignored.
   - Wait until another node can take the workloads, see [below](#waiting-for-the-other-nodes)
      - while waiting: NodeDrainStatus stays CORDONED, with what is missing in `Reason`
   - Retry Drain up to 5 times
      - between tries: NodeDrainStatus -> DRAINRETRYING
      - on failure: NodeDrainStatus -> FAILEDDRAIN
   - Wait until etcd keeps quorum without this node
      - while waiting: NodeDrainStatus -> CORDONED, with what is missing in `Reason`
   - NodeDrainStatus -> COMPLETE

### Waiting for the other nodes

A drain waits at two points, for a reboot, shutdown and EVE update alike:

1. Before the eviction, until another node is Ready and not cordoned. Evicted workloads would otherwise
   have no node to go to. A node is Ready for a while after its reboot before it is uncordoned.
1. After the eviction, until enough other etcd members are Ready to keep quorum once this node stops: more
   than half of all members, so both other nodes in a three node cluster. This comes last because another
   node can go down during the eviction.

Both waits together last at most `kubernetes.drain.quorum.wait.timeout` seconds, an hour by default, not
counting the eviction itself. The drain then continues, so that a cluster with a permanently failed node can
still be rebooted or updated: without evicting anything if the first wait timed out, and without quorum if
the second did. A node list which can't be read counts as not ready.

The quorum wait does not apply to a cluster with one or two etcd members on Kubernetes nodes, which includes
[2-Node HA](../../../docs/EVE-K-2-NODE-HA.md), nor to a node which is not an etcd member.

Look for `drain-wait`, `drain-wait-done` and `drain-wait-timeout` in the zedkube log.

## Cluster Leader Election

In the cluster mode, each node/device will report its own info and metrics as in KVM image, the cluster also needs to report the kubernetes stats as described above. There is no need for every node to report this. The cluster elects a leader as the cluster reporter. If the node can access the cluster, and it can get the configuration successfully from the controller, then it is eligible for participate in the election.

the election request is to request a 'lease' for the name "eve-kube-stats-leader" in the cluster with name space of 'eve-kube-app' for the node name of this device. If a node is a leader and lose the connection to the cluster, it will time out the 'lease', and next available node will be elected. If the node can not get the configuration from the controller, then it will stop the participation of the election.

If all the nodes in cluster are not connected to the cloud, then there is no need to report the stats anyway.

## Stale Master Node Removal

### The problem

In a 3-master (HA) k3s cluster with embedded etcd, removing one master and adding a replacement is a controller-driven "replace node" operation. When the operator triggers this in the controller UI, the controller stops shipping config to the removed device and starts shipping config to a brand-new device that should join as a master.

If the surviving nodes still carry the removed master as a `Node` object, k3s's view of etcd membership still includes the old member, and the new master's join attempt is rejected: k3s/etcd will not admit a new server while a stale member is in the cluster. The cluster is stuck until the stale `Node` is gone, at which point k3s's embedded-etcd controller drops the corresponding etcd member automatically and the new master can join. This was verified empirically on a live 3-master cluster — after `kubectl delete node` on the removed master, `etcdctl member list` reported only the 3 surviving members and the new master joined cleanly. EVE therefore only needs to drive the `Node` deletion; no separate `etcdctl member remove` is required.

### Approach

The controller is the source of truth for "which devices should currently be masters of this cluster." It now ships that list down to every surviving node as part of the edge-node cluster config; whenever the list changes, the surviving leader compares it against the local k8s view of control-plane nodes and deletes any control-plane `Node` whose UUID is no longer in the list. The decision is purely event-driven on cluster-config changes — there is no periodic sweep.

Ready/NotReady is intentionally not part of the predicate. The "replace node" operation may target a still-healthy master (the operator may want to swap hardware before it fails), so a NotReady gate would block the legitimate replace path. Worker nodes are out of scope because the list contains master UUIDs only — a worker UUID never matches, so workers can never be targeted by this sweep.

### Proto / type addition

The eve-api proto `EdgeNodeCluster` (`proto/config/edge_node_cluster.proto`) gains a new repeated-string field:

```proto
// UUIDs of all designated master/control-plane nodes in the cluster,
// as known to the controller. The elected kube-stats leader among
// surviving EVE nodes uses this list to prune k8s Node objects (and
// thereby k3s embedded etcd members) for masters the controller has
// removed (e.g. after a "replace node" operation in the UI).
// Workers are not listed here.
repeated string master_node_uuids = 13;
```

zedagent's `parseEdgeNodeClusterConfig` parses each entry with `uuid.FromString` and assigns the result to a new `MasterNodeIDs []uuid.UUID` field on `types.EdgeNodeClusterConfig`. If any UUID fails to parse, `MasterNodeIDs` is cleared and the rest of the cluster config is still published (no `publishEmptyENCC`). `EdgeNodeClusterStatus` is intentionally unchanged — the list is consumed entirely inside zedkube and is not re-published.

Empty `MasterNodeIDs` (older zedcloud that pre-dates the field, or a transient UUID parse error) is treated as "no opinion" and the sweep is skipped entirely.

### Leader-gated removal

The sweep runs from `applyClusterConfig` in `pkg/pillar/cmd/zedkube/clusterstatus.go`, at the tail of the success path, by calling `pruneStaleMasterNodes` in `pkg/pillar/cmd/zedkube/prunenodes.go`. It is **gated on the existing kube-stats leader election** described above: only the holder of the `eve-kube-stats-leader` lease performs the deletion; followers no-op. Reusing the existing lease guarantees exactly one node acts, with no new election state to manage.

The sweep logic:

1. Skip if `MasterNodeIDs` is empty (controller not yet upgraded).
2. Skip if `z.isKubeStatsLeader.Load() == false` (we are not the leader).
3. `clientset.CoreV1().Nodes().List(...)` with label selector `node-role.kubernetes.io/control-plane` — restricts the scope to master nodes; workers are never touched.
4. For each returned node, read its `node-uuid` label (the same UUID label used elsewhere in zedkube, e.g. `getLocalNode` in `drain.go`).
5. If that UUID is not in `MasterNodeIDs`, call `clientset.CoreV1().Nodes().Delete(...)`. Once the `Node` is gone, k3s removes the matching etcd member on its own.

Because the event-driven trigger is the ENCC change, an identical re-publish is short-circuited by the `reflect.DeepEqual` guard at the top of `applyClusterConfig` and the sweep does not re-run from that path.

To make rare event-driven misses self-healing, the leader also re-runs `pruneStaleMasterNodes` on a 10-minute ticker (`pruneStaleMasterInterval`) from the main loop in `zedkube.go`. The same leader/empty-list guards apply, so the branch is essentially free on followers and on nodes where the controller has not yet shipped the field. The ticker exists to cover three rare misses of the event-driven path:

1. Transient kube-API errors during `Nodes().List()` / `Nodes().Delete()` when the ENCC arrived.
2. A boot race where ENCC is published before this node has won the `eve-kube-stats-leader` lease — the event-driven sweep skips, and the `reflect.DeepEqual` short-circuit would otherwise prevent an identical re-publish from re-triggering.
3. Leader handoff: the previous leader received the ENCC but lost the lease before completing the sweep; the new leader hasn't seen an ENCC modify since taking over.

10 minutes is intentionally long: it is well above the kube-stats lease retry period and orders of magnitude smaller than typical operator patience for a stuck "replace node" operation, so the recovery window matches the failure mode without adding measurable load.

## Debugging

### PubSub NodeDrainRequest/NodeDrainStatus

/run/zedagent/NodeDrainRequest/global.json
/run/baseosmgr/NodeDrainRequest/global.json
/run/zedkube/NodeDrainStatus/global.json

The current node drain progress is available from the global NodeDrainStatus object found at
`cat /run/zedkube/NodeDrainStatus/global.json | jq .`

NodeDrainStatus can be forced by writing the object (in pillar svc container fs) to: /persist/kube-status/force-NodeDrainStatus-global.json

eg. to force disable drain:
echo '{"Status":1,"RequestedBy":1}' > /persist/kube-status/kubeforce-NodeDrainStatus-global.json

eg. to force deviceop drain complete:
echo '{"Status":9,"RequestedBy":2}' > /persist/kube-status/force-NodeDrainStatus-global.json

eg. to force baseosmgr drain complete:
echo '{"Status":9,"RequestedBy":3}' > /persist/kube-status/force-NodeDrainStatus-global.json

"Cannot evict pod as it would violate the pod's disruption budget":
If NodeDrainStatus can get stuck if attempting to drain a node running a pod where the pod has an
explicit spec.nodeName == "drain node".  Delete the pod to continue.
If workload is a statefulset declaing spec.nodeName and node is already cordoned.  Then deleting the pod is not sufficient
The statefulset must be deleted.

### NodeDrainRequest/NodeDrainStatus log strings

- NodeDrainRequest
- NodeDrainStatus
- cordonNode
- cordonAndDrainNode
- scheduleDeviceOperation
- baseOsHandleStatusUpdateUUID
- nodedrain-step
- kubevirt_node_drain_completion_time_seconds
  ...
  zgrep 'kubevirt_node_drain_completion_time_seconds' /persist/newlog/keepSentQueue/dev.log.1725511530990.gz | jq -r .content | jq -r .msg | cut -d ':' -f 2
  s34.559219
  ...

### Application Tracker or App-Tracker

In the Edge-Node Clustering setup, there are multiple EVE nodes handling the applications in a distributed way to prepare and handle the kubernetes cluster Pods and VMIs. The deployed application is downloaded onto all the nodes in the cluster, same for the cluster Network Instance and Volume Instance. Each node handles a different way to the application depending on the node is the Designated Node for the App, or if the kubernetes scheduling has scheduled the application to another node, etc. It is not easy to debug the distributed system when there is an issue encountered.

The service 'zedkube' offers an App-Tracker http service on `127.0.0.1:12346`, reachable only from the node itself. It displays the application status in the node or in the entire cluster.

With the URL `http://127.0.0.1:12346/app/<app name or uuid>`
it will return the Application state being published by each relevant microservices in pillar and the cluster status. Given the AppInstanceConfig data, we can gather the volume instances and network instances information, and further explore the volume and network related states. The Json file includes those items:

- EdgeNode Info
- EdgeNode Cluster Status
- Kubernetes lease Information (for Cluster status reporter)
- last 10 lines of /persist/kubelog/k3s-install.log
- App Instance Config Info
- Volume Config Info
- Network Instance Status
- EdgeNode Cluster App Status by zedkube
- App Network Config by zedmanager
- App Network Status by zedrouter
- App Volume Status
- App ContentTree Status
- App Network Config by zedmanager
- App Instance Status by zedmanager
- App Domain Config my zedmanager
- App Domain Status by domainmgr
- App Domain Metrics by domainmgr
- App Disk Metrics by volumemgr

For entire cluster status of the App, with the URL `http://127.0.0.1:12346/cluster-app/<app name or uuid>`
The node will gather the above App status on the node, then it will query the cluster on all the cluster-intf-ip of the other nodes on the cluster. Then it sends out the authenticated HTTPS query to the Cluster Status Server on those endpoints with the 'app name or app uuid' in URL to goather the APP status on those nodes, and merge the json results for the query reply to the user.

To use this, one example can be to use Edgeview with TCP command on any node of the cluster:

  edgeview.sh tcp/127.0.0.1:12346

then go to a web browser (or use 'curl'), enter url: `http://localhost:9001/app/<app name or uuid>` for the particular node status of the App, or enter url: `http://localhost:9001/cluster-app/<app name or uuid>` for the cluster status of the App.

If the \<app name or uuid\> is empty in the URL, then the query reply only returns the cluster related status. (the above first 4 items in the list)

## Kubernetes Service and Ingress Networking

### Service and Ingress Overview

zedkube periodically collects information about exposed Kubernetes services and ingresses across all namespaces (except system namespaces like `kube-system`, `kubevirt`, `longhorn-system`, `cdi`, and `eve-kube-app`), and publishes this information through `KubeUserServices` for consumption by other microservices. This enables EVE to implement specific network traffic rules for these services.

For applications that do not use EVE CNI and rely on the default Pod 'eth0' interface for Pod external access, the traffic must be routed through the cni0 interface with source IP addresses in the '10.42.x.0/24' prefix range. This outbound traffic to external endpoints requires proper marking to ensure that return traffic is allowed according to the flow setup established for the Pod. This marking is essential for maintaining proper network connectivity for Pods using the default kubernetes CNI configuration.

### Implementation

The collector for Kubernetes services and ingresses runs on a timer-based interval and performs the following operations:

1. **Service Collection**: The `collectKubeSvcs` function calls `GetAllKubeServices` to gather information about all services across non-system namespaces. For each service:
   - Extracts metadata like name, namespace, protocol, port, node port, and service type
   - For LoadBalancer services, collects the LoadBalancer IP from:
     - The requested IP in the service spec (`LoadBalancerIP`)
     - Any external IPs configured for the service
     - Any `kube-vip.io/loadbalancerIPs` annotations

2. **Ingress Collection**: The `collectKubeSvcs` function also calls `GetAllKubeIngresses` to gather information about all ingresses across non-system namespaces. For each ingress:
   - Extracts metadata like name, namespace, hostname, path, path type, protocol
   - Records the ingress IP address from the LoadBalancer status
   - Maps the ingress to the backend service and port

3. **Publication**: The collected service and ingress information is published as a combined `KubeUserServices` object containing:
   - `UserService` - a slice of `KubeServiceInfo` objects
   - `UserIngress` - a slice of `KubeIngressInfo` objects

### Network Rule Generation

The Network Interface Manager (`nim`) microservice subscribes to the `KubeUserServices` publication from zedkube. When changes are detected, it triggers an update to the network ACL rules in the Linux iptables mangle table through the `addKubeServiceRules` function:

1. **TCP and UDP Service Rules**:
   - For services with LoadBalancer IPs, creates destination-specific rules matching IP+port combinations
   - For NodePort services and LoadBalancer services without specific IPs, creates generic port-only rules
   - Both use connection marking to identify the traffic type (e.g., `in_tcp_svc_port`, `in_udp_svc_port`)

2. **HTTP and HTTPS Ingress Rules**:
   - Creates destination-specific rules for unique ingress IPs on ports 80 (HTTP) and 443 (HTTPS)
   - Creates generic port-only rules for ingresses without specific IPs
   - Uses connection marking to identify the traffic type (e.g., `in_http_ingress`, `in_https_ingress`)

This implementation ensures that external traffic to Kubernetes services and ingresses is properly identified and can be subjected to appropriate traffic control policies.

### Kube-VIP Load Balancer Service (native k8s orchestration)

For clusters with native Kubernetes orchestration enabled — `CLUSTER_TYPE_K3S_BASE`, or
`CLUSTER_TYPE_REPLICATED_STORAGE` with `EdgeNodeCluster.enable_native_k8s_orchestration`
set — EVE supports controller-driven Kubernetes `LoadBalancer` services via
[kube-vip](https://kube-vip.io/). The controller configures a network interface and an IP
CIDR pool; kube-vip then allocates IPs from that pool to `LoadBalancer`-type services and
advertises them via ARP on the specified interface. Because kube-vip operates in ARP mode,
all cluster nodes must be on the same Layer 2 network segment.

`zedagent` populates `EdgeNodeClusterConfig.LBInterfaces` from `LoadBalancerService`
whenever `EdgeNodeClusterConfig.NativeK8sOrchestrationEnabled()` is true, so the rest of
the pipeline below is identical for both cases.

#### Architecture Overview

```text
┌──────────────────────────────┐   ┌────────────────────────────────────┐
│  Cloud Controller            │   │  Kubernetes Operator               │
│                              │   │                                    │
│  EdgeNodeCluster config:     │   │  Git repo / Helm chart:            │
│    LoadBalancerService:      │   │    kind: Deployment                │
│      interface: "eth0"       │   │      containers: [myapp]           │
│      ip_prefix: "10.1.2.0/28"│   │    kind: Service                   │
│                              │   │      spec:                         │
│                              │   │        type: LoadBalancer          │
│                              │   │        ports: [{port: 80}]         │
└──────────────┬───────────────┘   └──────────────┬─────────────────────┘
               │ proto (zedagent)                 │ kubectl apply / Helm
               ▼                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│  EVE Device Cluster (K3S_BASE, 1–N nodes)                          │
│                                                                    │
│  Bootstrap node                                                    │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │  zedagent → EdgeNodeClusterConfig (pubsub)                  │   │
│  │  zedkube  → EdgeNodeClusterStatus.LBInterfaces[] (pubsub)   │   │
│  │  cluster-init.sh reads status JSON                          │   │
│  │    └─→ kubevip-apply.sh eth0 10.1.2.0/28                    │   │
│  │         ├─ kube-vip DaemonSet        (kube-system)          │   │
│  │         └─ kube-vip-cloud-provider   (kube-system)          │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                    │
│  Kubernetes (all nodes)                                            │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │  Pod: myapp (scheduled by k3s)                              │   │
│  │  Service: type=LoadBalancer                                 │   │
│  │    kube-vip-cloud-provider assigns VIP from 10.1.2.0/28     │   │
│  │    kube-vip DaemonSet advertises VIP via ARP on eth0        │   │
│  │                                                             │   │
│  │  External client → 10.1.2.1:80 → Pod                        │   │
│  └─────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────┘
```

k3s's built-in ServiceLB (Klipper) and Traefik are disabled for `K3S_BASE` clusters
since kube-vip replaces ServiceLB and users bring their own ingress controllers if needed.

#### EVE-API

The controller sends `LoadBalancerService` inside `EdgeNodeCluster`. The proto definition is:

```protobuf
message LoadBalancerInterface {
    string interface_name = 1;      // network interface for VIP advertisement
    repeated string address_cidrs = 2; // IP CIDR pool(s) for LB allocation
}

message LoadBalancerService {
    repeated LoadBalancerInterface interfaces = 1;
}
```

The API supports multiple interfaces each with multiple CIDR pools. The current EVE
implementation supports **one interface and one IP prefix** from the first entry;
additional entries are parsed and stored in `EdgeNodeClusterConfig.LBInterfaces[]`
but not yet applied by `cluster-init.sh`.

The corresponding pillar types:

```go
// LBInterfaceConfig pairs a network interface with its IP CIDR pool.
// Used in both EdgeNodeClusterConfig and EdgeNodeClusterStatus.
type LBInterfaceConfig struct {
    Interface string // logical label of the network interface
    IPPrefix  string // CIDR pool in string form, e.g. "10.1.2.0/28"
}
```

#### Data Flow

```text
Controller proto (EdgeNodeCluster.LoadBalancerService)
  → zedagent: parse, populate EdgeNodeClusterConfig.LBInterfaces[]
  → pubsub: EdgeNodeClusterConfig
  → zedkube: relay to EdgeNodeClusterStatus.LBInterfaces[] (bootstrap node only)
  → kube container (cluster-init.sh): reads EdgeNodeClusterStatus JSON
      LB added/changed → kubevip-apply.sh <iface> <cidr>
      LB removed       → kubevip-delete.sh
```

Only the bootstrap node applies kube-vip; worker and non-bootstrap server nodes leave
`LBInterfaces` empty in their published `EdgeNodeClusterStatus`.

#### Components deployed in the cluster

- **kube-vip DaemonSet** (`kube-system`): runs on control-plane nodes, manages VIP
  assignment and ARP advertisement in ARP mode.
- **kube-vip-cloud-provider Deployment** (`kube-system`): watches `LoadBalancer`
  services and allocates IPs from the configured CIDR pool via a `kubevip` ConfigMap.

#### DeviceNetworkStatus

kube-vip assigns VIPs by adding addresses to the host network interface (via
`hostNetwork: true`). These addresses appear in EVE's netlink enumeration and are
filtered out of `DeviceNetworkStatus.AddrInfoList` by `dpcmanager` using the
`LBIPPrefix` range — preventing them from being used as source IPs for
controller-bound traffic.

kube-vip runs as a DaemonSet on **all** control-plane nodes, not just the
bootstrap node, so VIPs appear on every node's interface. `dpcmanager` therefore
needs the LB CIDR on all nodes to perform the filter correctly. Because
`EdgeNodeClusterStatus.LBInterfaces` is intentionally empty on non-bootstrap
nodes (to prevent `cluster-init.sh` from applying kube-vip there), a separate
field `EdgeNodeClusterStatus.LBIPPrefixes` carries the raw CIDR strings and is
populated by `zedkube` on **every** node regardless of bootstrap role.
`dpcmanager` uses `LBIPPrefixes` — not `LBInterfaces` — for the VIP filter.

#### Management IP / LB CIDR conflict detection

A kube-vip VIP and the management IP can share an interface — kube-vip
adds VIPs to the same L3 port that carries the mgmt IP, and the controller is
expected to configure an LB CIDR that is a sub-range of the subnet disjoint from
the mgmt IP (for example, mgmt IP `10.1.1.1/24` and LB CIDR `10.1.1.200/29`).
The mgmt IP may be DHCP-assigned or statically configured. That co-existence is normal
and the `dpcmanager` filter above is what keeps the VIPs from leaking into
controller-bound source-address selection.

The misconfiguration we guard against is when the controller sends an LB CIDR
that *contains* the mgmt IP (e.g. mgmt IP `10.1.1.1` and LB CIDR
`10.1.1.0/28`). kube-vip-cloud-provider would then allocate `10.1.1.1` as a
service VIP and add it as `/32` on whichever node holds the VIP leader role.
That `/32` can float to any node; when it lands on a different node it wins
ARP for `10.1.1.1`, misrouting controller traffic and breaking the LB service.

Every L3 port is checked against each LB CIDR (not just the LB interface):
any local IP inside the CIDR could be allocated as a VIP, and when the `/32`
floats to another node it wins ARP, breaking mgmt or app routing.

Every node runs the check and reports the result in `LBConfigError`:

- **Bootstrap** (`resolveLBInterfaces`): omits the conflicting entry from
  `LBInterfaces` so kube-vip is not applied; surfaces the error via
  `KubeLBPoolStatus.Error`.
- **Non-bootstrap** (`checkLBCIDRConflict`): sets `LBConfigError` only.

`applyDNS` re-publishes `EdgeNodeClusterStatus` on every DNS update whenever
LB is configured, so the check re-runs as IP assignments change.

#### Stale LoadBalancer service detection

When kube-vip is removed or reconfigured, existing `LoadBalancer`-type services may
retain allocated IPs that are no longer managed or advertised. Two conditions are
detected and published in `KubeUserServices.ServiceError`:

- **kube-vip removed**: no kube-vip ConfigMap but services still hold allocated IPs.
  The VIPs are no longer announced via ARP; traffic to those IPs silently drops.
- **prefix changed**: kube-vip is running with a new CIDR but services hold IPs from
  the old range. Those IPs are outside the active pool and will not be re-advertised.

In both cases the operator must delete the affected `LoadBalancer` services. Kubernetes
does not automatically release the IPs when the LB provider is removed or reconfigured.

#### User Application Examples

Once the controller has configured kube-vip on the cluster, users deploy their
applications independently of EVE — via Helm charts, plain YAML manifests, or any
Kubernetes-native tooling — and simply declare a `Service` of type `LoadBalancer`.
kube-vip-cloud-provider automatically allocates a VIP from the configured CIDR pool.
No EVE-specific configuration is required on the application side.

##### 1. Basic single-instance app

One pod, one VIP. The simplest case.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
  namespace: user-app-ns
spec:
  replicas: 1
  selector:
    matchLabels:
      app: my-app
  template:
    metadata:
      labels:
        app: my-app
    spec:
      containers:
      - name: nginx
        image: nginx:alpine
        ports:
        - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: my-app-lb
  namespace: user-app-ns
spec:
  type: LoadBalancer
  selector:
    app: my-app
  ports:
  - port: 80
    targetPort: 80
```

kube-vip allocates the next free IP from the pool (e.g. `192.168.1.24`) and the app
is reachable at `http://192.168.1.24`.

##### 2. Load-sharing across two nodes (Deployment with pod anti-affinity)

Two replicas spread across two nodes via `podAntiAffinity`. kube-vip round-robins
connections across all pods behind the service.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app-rr
  namespace: user-app-ns
spec:
  replicas: 2
  selector:
    matchLabels:
      app: my-app-rr
  template:
    metadata:
      labels:
        app: my-app-rr
    spec:
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
          - labelSelector:
              matchLabels:
                app: my-app-rr
            topologyKey: kubernetes.io/hostname
      containers:
      - name: nginx
        image: nginx:alpine
        ports:
        - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: my-app-rr-lb
  namespace: user-app-ns
spec:
  type: LoadBalancer
  selector:
    app: my-app-rr
  ports:
  - port: 80
    targetPort: 80
```

If one node drains or reboots, the remaining pod continues serving traffic uninterrupted.

##### 3. Multiple services sharing one VIP on different ports

Use the `kube-vip.io/loadbalancerIPs` annotation to pin both services to the same IP.
They must use different external ports. IP sharing requires **all** services sharing
that IP to use the annotation — if any service holds the IP via auto-allocation (no
annotation), it is treated as exclusively owned and annotation-based sharing on that
same IP will fail with the new service staying `<pending>`.

In the context of these examples, example 1 auto-allocates `.24` to `my-app-lb`, so
example 3 must target a different IP (`.25` below). If example 1 is not deployed,
example 3 can freely use `.24` for both services.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: app-a-lb
  namespace: user-app-ns
  annotations:
    kube-vip.io/loadbalancerIPs: "192.168.1.25"
spec:
  type: LoadBalancer
  selector:
    app: app-a
  ports:
  - port: 8080
    targetPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: app-b-lb
  namespace: user-app-ns
  annotations:
    kube-vip.io/loadbalancerIPs: "192.168.1.25"   # same VIP, different port
spec:
  type: LoadBalancer
  selector:
    app: app-b
  ports:
  - port: 9090
    targetPort: 9090
```

Both services are reachable at `192.168.1.25` on their respective ports, using only
one IP from the pool.

##### 4. Ingress controller fronted by a single LB VIP (recommended for HTTP/HTTPS apps)

Deploy one ingress controller (e.g. `ingress-nginx`) as a `LoadBalancer` service.
It receives one VIP. All HTTP/HTTPS apps are then served through that VIP using
`Ingress` resources with hostname or path routing — consuming no additional VIPs
regardless of how many apps are added.

```bash
helm install ingress-nginx ingress-nginx/ingress-nginx \
  --namespace ingress-nginx --create-namespace
# The controller service gets a VIP, e.g. 192.168.1.25
```

```yaml
# Each app uses ClusterIP (not LoadBalancer) and routes through the ingress
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app-c
  namespace: user-app-ns
spec:
  replicas: 1
  selector:
    matchLabels:
      app: app-c
  template:
    metadata:
      labels:
        app: app-c
    spec:
      containers:
      - name: app-c
        image: nginx:alpine
        ports:
        - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: app-c
  namespace: user-app-ns
spec:
  type: ClusterIP
  selector:
    app: app-c
  ports:
  - port: 80
    targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app-c-ingress
  namespace: user-app-ns
spec:
  ingressClassName: nginx
  rules:
  - host: app-c.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: app-c
            port:
              number: 80
```

Multiple apps can share `192.168.1.25` this way, differentiated by hostname or path.
The ingress controller itself can be deployed in any namespace (e.g. `ingress-nginx`).

### Example

For a LoadBalancer service exposed at 192.168.86.200:80 and an ingress at 10.244.244.1:443, the system will:

1. Collect these services and ingresses via the collector
2. Create a TCP rule for the LoadBalancer service matching destination 192.168.86.200 port 80
3. Create an HTTPS rule for the ingress matching destination 10.244.244.1 port 443
4. Apply appropriate connection marking to allow for traffic control policies

### Authorized Cluster Endpoint (ACE)

The Authorized Cluster Endpoint (ACE) feature enables secure local cluster access via kubectl on port 6443. This implementation focuses on handling services in the `cattle-system` namespace and provides special port remapping for cluster access.

#### Implementation Details

1. **Service Type Conversion**:
   - Services in the `cattle-system` namespace with port 443 are automatically converted to NodePort services
   - The NodePort is explicitly set to 6443 to maintain consistent access

2. **ACEenabled Flag**:
   - The ACEenabled flag controls the behavior of service conversion
   - When enabled, it triggers the special handling of cattle-system namespace services
   - Affects how the service is processed in the getIntenedFilterFules function

3. **Traffic Rules**:
   - Special iptables rules are created when running in HVTypeKube mode
   - These rules specifically handle traffic to port 6443
   - Ensures proper routing of kubectl commands to the cluster endpoint

4. **Mangle Table Handling**:
   - Services in the cattle-system namespace are excluded from standard mangle table markrules
   - This exclusion prevents interference with the ACE functionality
   - Maintains separation between ACE traffic and regular service traffic

#### Usage

The ACE feature automatically configures the necessary network rules when enabled, allowing:

- Local kubectl access via port 6443
- Secure communication with the cluster control plane with cluster webhook for verification

This implementation ensures that local cluster management tools can reliably connect to the cluster while maintaining security and proper traffic routing.
