# Application Instance Management Agent in EVE (aka zedmanager)

## Overview

Zedmanager does the overall orchestration of application instances in EVE.
This means receiving configuration from the controller via zedagent, and reporting results to the controller via zedagent, and then using other EVE microservices to manage the different parts of the orchestration.

- Using volumemgr to create the (disk) volumes for the application instance
- Using zedrouter to create the network adapters and local services like DHCP and DNS for the application instance (note that zedrouter separately sets up the network instances to which these adapters are attached)
- Using domainmgr to assign any I/O adapters to the application instance
- Using domainmgr to run the application instance

## Overall flow for creation

- zedmanager handles an AppInstanceConfig received from zedagent.
- zedmanager uses the TBD ResolveConfig to ask that any content tags are resolved to hashes
- downloader does that resolution and responds with a ResolveStatus
- zedmanager uses the VolumeConfig to ask for the existence of the volumes it needs
- volumemgr handles that (using the downloader and verifier as needed) and responds with a VolumeStatus
- zedmanager uses AppNetworkConfig to request the existence of the network adapters
- zedrouter processes AppNetworkConfig, creates/updates Linux bridges, allocates IP addresses, etc and provides an AppNetworkStatus back
- zedmanager uses DomainConfig to ask for I/O adapter assignment
- zedmanager also uses DomainConfig to ask that the app instance be run (using the Activate field)
- domainmgr processes DomainConfig and provides a DomainStatus. It uses different hypervisor/runtime plugins for this purpose.

Throughout this processes there are state updates and progress indication, including transient and permanent errors, flowing in the reverse direction from the various above Status publications, which zedmanager collects and feeds back to zedagent using the AppInstanceStatus publication.

Each source of trouble keeps its own condition in `AppInstanceStatus.Conditions`: the config, a snapshot rollback, the snapshots, the domain, the network, the volumes, memory, and a config change waiting for a restart or a purge. A source sets and clears only its own condition, so one source never wipes another's message. The status (`ErrorAndTimeWithSource`) shows the most severe active condition, ties going by that order, and each keeps the time it first appeared. An Error means the application instance cannot go on until someone acts; a Warning, that it waits or retries by itself; a Notice, that it is on its way. zedagent sends the controller every active condition, the top one first.

Errors reported by the app's own runtime (for example, a failure applying cloud-init config) arrive separately, in the AppRuntimeStatus publication from zedrouter. zedmanager copies them into AppInstanceStatus.RuntimeErr, which is kept apart from the lifecycle error so that neither replaces the other, and clears RuntimeErr when zedrouter unpublishes the AppRuntimeStatus. zedagent sends it to the controller after the conditions, as a separate AppErr entry.

## Overall flow for deletion

In general this flows in the reverse direction of the create, in that the runtime needs to be halted before the I/O adapters, network bridges, and volumes can be released.

## Handling modifications

zedmanager can handle a set of modifications to the AppInstanceConfig object.
The key one is to be able to update the ACLs for the network part while the application instance keeps running.

zedmanager can also handle two commands; a restart and a purge command.

The restart means restarting/rebooting the application instance; it applies the changes waiting for a restart (see below). This is fed down to domainmgr as a Activate=false followed by Activate=true sequence of operation.

The purge means replacing the first volume (the "boot disk") with a copy recreated from the immutable content. As part of that it is also possible to add and drop virtual disks. Network adapters and I/O adapters can also be changed as part of a purge, but need only a restart (see below).

The purge orchestration takes pains to minimize the downtime for the application by creating the new volume or volumes (which might involve downloading and verifying new versions or new content) while the application is running using the old volumes. After that the application instance is halted, and the I/O and network adapters are released. Then the instance is recreated and booted using the new volumes and I/O plus networking adapters.

### The running config and changes waiting for a restart or a purge

Some settings apply only when the application instance starts: the VM settings (FixedResources), the directly assigned (passthrough) I/O adapters and the virtual network adapters. The volumes change only with a purge. zedmanager keeps what the running instance was started with in `AppInstanceStatus.RunningConfig`. Until the instance starts, it follows the config: zedmanager takes the config as the running config on every update until then, and at the start, which includes the start after a restart has brought the domain down. The volumes change only when the application instance is created and when a purge recreates them; of the volumes, only where each is mounted follows the config at each start. The DomainConfig and the AppNetworkConfig are published from it, so a change to any of these settings waits for the next start or purge, and neither domainmgr nor zedrouter reconfigures anything underneath the running guest. Everything else applies at once, the ACLs of the network adapters included.

While such a change waits, the application instance carries one warning, worked out from the current state on every update:

```text
Restart required to apply the changed settings: VCpus 1 -> 2; network adapter 2 added
Purge required to apply the changed settings: volume 1 replaced; VCpus 1 -> 2
```

The list names the settings; it shows old and new values only for numbers, booleans and enums, so that no string such as a VNC password, no MAC and no IP address reaches the controller. A change that needs a restart is reported while the instance runs and is meant to keep running, and no restart or purge is under way; otherwise the next start applies it. A change that needs a purge is reported until a purge is under way, also when the application instance is halted.

For debugging, zedmanager publishes the pending config, what the instance runs with after its next start or purge, as `AppInstancePendingConfig` next to the status: a diff of `/run/zedmanager/AppInstanceStatus/<uuid>.json` (its `RunningConfig`) and `/run/zedmanager/AppInstancePendingConfig/<uuid>.json` shows what waits, apart from ACL changes, which apply at once. Nothing subscribes to it.

### Applications that hold their resources across a reboot

When applications compete for memory, a passthrough adapter or CPUs, the one that was running before a reboot gets them again after it, whatever order the applications start in. An application holds the memory, adapters and CPUs it runs with from the moment its instance has them (`AppInstanceStatus.Activated`), and keeps holding while it runs, until the user's intent to run it ends: it is deleted, or stopped by the controller (Activate off), by the local profile or, on EVE-k, by the cluster. A holder that does not run, such as one after a reboot, also stops holding:

- when something it needs to start has failed: an Error in its config, its domain, its network or its volumes. It cannot start until someone acts, so its resources go to others. A Warning, which waits or retries by itself, keeps it a holder, and so does a failed snapshot or rollback;
- when it does not fit in memory even when only the holders ahead of it are counted. The memory check orders holders by UUID, so when holders no longer fit together, say after one asked for more memory, the first ones keep their memory and the others give it up.

A restart, a purge, a reboot, a shutdown and a power loss do not end holding. zedagent stops the applications for a device reboot, shutdown or poweroff with Activate off and `StopForDeviceOperation` set in the same config, which tells such a stop from one by the user.

zedmanager is the only writer of the record: `AppInstanceStatus.Holder`, and one file per holder in `/persist/vault/active-app-instance-config/` that carries it across the reboot. Once the whole config has arrived after a boot, the files of applications that are no longer configured are removed. The memory check counts a holder that has not started yet as using the memory of its config, and, unless `memory.apps.ignore.check` is set, until the whole config has arrived only holders start.

zedmanager tells domainmgr which applications are holders, and which adapters each is configured with, in its demand set (`CPUDemandSet`). domainmgr plans ahead of the others the holders that held their CPUs when the device booted, so a start during the boot does not move the plan ([CPU-PLACEMENT.md](../../../docs/CPU-PLACEMENT.md)), and keeps the adapters a holder is configured with for it until it starts ([domainmgr.md](domainmgr.md)).

## Communication

### zedmanager and volumemgr

Zedmanager communicates with the volumemgr by sending VolumeRefConfigs (VRC) and receiving VolumeRefStatuses (VRS). Both objects represent the link between a volume and an application instance and therefore contain parameters such as

- Volume UUID
- Volume Generation Counter
- Volume Local Generation Counter
- App Instance UUID

to represent that connection. There can be only one VolumeRefConfig and VolumeRefStatus per link, so these parameters also form a unique key to represent a VRC or VRS instance. Both VRC and VRS describing the same link will have the same key, so they can be easily matched.

The VRC, which initially comes from DeviceConfig and is part of AppInstanceConfig, also carries the information about the volume mount point for the application instance. This information is immutable.
Additionally, the VRC will carry a command (`vrc.VerifyOnly`) from zedmanager about how far the volume initialization should go. Initially, volumemgr will be instructed to only download and verify all volumes (`vrc.VerifyOnly == true`). Later in the process of starting the application instance, zedmanager will send a `vrc.VerifyOnly == false` command to volumemgr to actually create the volume.
Although the set of VRCs in the AppInstanceConfig is immutable, the zedmanager can control the creation and deletion of volumes by publishing (`MaybeAddVolumeRefConfig`) or unpublishing (`MaybeRemoveVolumeRefConfig`) the VRCs to the volumemgr.

The VRS is published by the volumemgr to the zedmanager to inform about the status of the volume creation process. However the zedmanager maintains it's own set of VRSs inside AppInstanceStatus which is created to resemble the corresponding set of VRCs upon their arrival. This set of VRSs is managed by the zedmanager and only occasionally synchronized with the state coming from the volumemgr. The VRSs in the AppInstanceStatus are used to keep track of the volumes even when their VRCs are removed from the AppInstanceConfig during an update or purge operation. They play a big part in determining the current state for zedmanager's state machine and it's logic. And of course the VRSs in the AppInstanceStatus are also used to inform the controller about the current state of the volumes.
