# EVE Runtime Configuration Properties

The single source of truth for these runtime configuration properties is
`NewConfigItemSpecMap()` in [`pkg/pillar/types/global.go`](../pkg/pillar/types/global.go).
This document mirrors the key names, types, defaults, and ranges defined there.

| Name | Type | Default | Min Value | Max Value | Description |
| ---- | ---- | ------- | --------- | --------- | ----------- |
| app.allow.vnc | boolean | false | - | - | allow access to EVE's VNC ports from external IPs |
| app.boot.order | string | "" | - | - | Set device-wide default boot order for VMs. Supported values: "" (default UEFI behavior), "usb" (prioritize USB devices), "nousb" (remove USB devices from boot order). Can be overridden per-VM via Controller API (VmConfig.boot_order) or LPS (/api/v1/appbootinfo). See [VM-BOOT-ORDER.md](VM-BOOT-ORDER.md) for details. |
| app.fml.resolution | string | "" | - | - | Set system-wide value of forced resolution for applications running in FML mode, it can be one of [predefined](/pkg/pillar/types/global.go) FmlResolution* values. |
| timer.config.interval | integer in seconds | 60 (1 minute) | 5 | 86400 (1 day) | how frequently device gets config (needs a reboot to take effect) |
| timer.cert.interval | integer in seconds | 86400 (1 day) | 60 (1 minute) | 4294967295 (max uint32) | how frequently device checks for new controller certificates |
| timer.metric.interval | integer in seconds | 60 (1 minute) | 5 | 3600 (1 hour) | how frequently device reports metrics |
| timer.hardwarehealth.interval | integer in seconds | 43200 (12 hours) | 21600 (6 hours) | 4294967295 (max uint32) | how frequently device reports hardware health information (ECC, SMART) to controller |
| timer.deviceinfo.interval | integer in seconds | 600 (10 minutes) | 30 | 4294967295 (max uint32) | how frequently device is forced to report device info to controller even though nothing changed (needs a reboot to take effect) |
| timer.metric.diskscan.interval | integer in seconds | 300 (5 minutes) | 5 | 3600 (1 hour) | how frequently device should scan the disk for metrics |
| timer.location.cloud.interval | integer in seconds | 3600 (1 hour) | 300 (5 minutes) | 4294967295 (max uint32) | how frequently device reports geographic location information to controller |
| timer.location.app.interval | integer in seconds | 20 | 5 | 3600 (1 hour) | how frequently device reports geographic location information to applications (to local profile server and to other apps via metadata server) |
| timer.ntpsources.interval | integer in seconds | 600 (10 minutes) | 60 (1 minute) | 4294967295 (max uint32) | how frequently device forcibly reports information about NTP sources to which EVE has established a connection for the NTP synchronization. Requests are also sent to the controller if the list of NTP peers or NTP peer fields, such as mode, state, have changed. (doesn't need a reboot to take effect) |
| timer.send.timeout | timer in seconds | 120 (2 minutes) | 0 | 3600 (1 hour) | time for each http/send |
| timer.dial.timeout | timer in seconds | 10 | 0 | 3600 (1 hour) | maximum time allowed to establish connection |
| timer.reboot.no.network | integer in seconds | 604800 (7 days) | 120 (2 minutes) | 4294967295 (max uint32) | reboot after no cloud connectivity |
| timer.update.fallback.no.network | integer in seconds | 300 (5 minutes) | 60 (1 minute) | 4294967295 (max uint32) | fallback after no cloud connectivity |
| timer.test.baseimage.update | integer in seconds | 600 (10 minutes) | 30 | 3600 (1 hour) | commit to update |
| timer.gc.vdisk | integer in seconds | 3600 (1 hour) | 60 (1 minute) | 4294967295 (max uint32) | garbage collect unused instance virtual disk |
| timer.defer.content.delete | integer in seconds | 0 | 0 | 86400 (1 day) | if set, keep content trees around for reuse after they have been deleted |
| timer.download.retry | integer in seconds | 600 (10 minutes) | 60 (1 minute) | 4294967295 (max uint32) | retry a failed download |
| timer.download.stalled | integer in seconds | 600 (10 minutes) | 20 | 4294967295 (max uint32) | cancel a download that has made no progress, or has not been picked up by the transport, for this long |
| timer.boot.retry | integer in seconds | 600 (10 minutes) | 10 | 4294967295 (max uint32) | retry a failed domain boot |
| timer.port.georedo | integer in seconds | 3600 (1 hour) | 60 (1 minute) | 4294967295 (max uint32) | redo IP geolocation |
| timer.port.georetry | integer in seconds | 600 (10 minutes) | 5 | 4294967295 (max uint32) | retry geolocation after failure |
| timer.port.testduration | integer in seconds | 30 | 10 | 3600 (1 hour) | wait for DHCP to give address |
| timer.port.testinterval | timer in seconds | 300 (5 minutes) | 60 (1 minute) | 3600 (1 hour) | retest the current port config |
| timer.port.testfailinterval | timer in seconds | 300 (5 minutes) | 60 (1 minute) | 3600 (1 hour) | minimum time a port config must wait after a verification failure before it is eligible to be retested |
| timer.port.timeout | timer in seconds | 15 | 0 | 3600 (1 hour) | time for each http/send |
| timer.port.testbetterinterval | timer in seconds | 600 (10 minutes) | 0 | 4294967295 | retry the highest-priority port configuration when the current port configuration is a lower-priority fallback |
| network.fallback.any.eth | "enabled" or "disabled" | disabled | - | - | if no connectivity try any Ethernet, WiFi, or LTE with DHCP client (enabled forcefully during onboarding if no network config) |
| network.download.max.cost | 0-255 | 0 | 0 | 255 | [max port cost for download](DEVICE-CONNECTIVITY.md) to avoid e.g., LTE ports |
| network.mgmt.dscp | 0-63 | 0 | 0 | 63 | DSCP value set on the TCP connections EVE opens to the controller (configuration, info, metrics, attestation, certificates, flow logs, logs, registration, connectivity tests and diagnostics), including the connection to an explicit proxy used to reach it. 0 disables the marking. A change applies to new connections without a reboot. Other traffic (e.g. image downloads, EdgeView, LOC, SCEP, applications) is not marked, nor are the controller requests captured for network tracing |
| blob.download.max.retries | 1-10 | 5 | 1 | 10 | max download retries when image verification fails. |
| volumemgr.worker.pool.size | integer | 20 | 1 | 200 | max number of concurrent volumemgr background jobs (loading images into the CAS, preparing/creating/destroying volumes, creating/applying/deleting snapshots). Work exceeding the limit is deferred and retried, so this bounds throughput; raise it on nodes deploying many app instances at once (doesn't need a reboot to take effect) |
| downloader.transport.handlers | integer | 11 | 1 | 1024 | number of workers of the downloader's zedUpload transport, which is also the depth of the request queue in front of them; a download whose request finds the queue full retries the submission for up to timer.download.stalled. The transport is sized once, when the downloader starts, so a change takes effect at the next reboot |
| debug.disable.dhcp.all-ones.netmask | boolean | false | - | - | deprecated; retained only to avoid reporting errors for older deployments where this option is still configured |
| debug.enable.usb | boolean | true | - | - | allow USB e.g. keyboards on device (true until the device is onboarded, then the controller's default of false applies unless the controller sets it; forced to false while `/config/local_access_disabled` exists) |
| debug.enable.vga | boolean | true | - | - | allow VGA console on device (true until the device is onboarded, then the controller's default of false applies unless the controller sets it; forced to false while `/config/local_access_disabled` exists) |
| debug.enable.ssh | authorized ssh key | "" | - | - | allow ssh to EVE; empty string disables SSH |
| debug.enable.console | boolean | true | - | - | allow console access to EVE, i.e. a root login on every console named on the kernel command line (true until the device is onboarded, then the controller's default of false applies unless the controller sets it; forced to false while `/config/local_access_disabled` exists; applied on every boot and whenever the value changes, no reboot needed) |
| debug.enable.vnc.shim.vm | boolean | false | - | - | allow VNC access to the container application shim VM (reboot required to disable) |
| datastore.http.security.allowinsecureauth | boolean | false | - | - | allow sending authorization header over unencrypted http connection |
| storage.dom0.disk.minusage.percent | integer percent | 20 | 20 | 80 | min. percent of persist partition reserved for EVE itself (`dom0` is the Xen-era name of the host) |
| storage.dom0.disk.maxusagebytes | integer bytes | 2147483648 | 104857600 | 4294967295 (max uint32) | max bytes of persist partition that EVE itself can use |
| storage.vault.trim.credit.margin.percent | integer percent | 5 | 0 | 100 | EVE-k on ZFS: percent of the disk size that the free space of the ZFS pool must keep above the blocks volumemgr stops counting as EVE overhead because a vault trim would release them (maintenance mode decision only). 100 disables the credit |
| storage.zfs.reserved.percent | integer percent | 20 | 1 | 99 | min. percent of persist partition reserved for zfs performance |
| storage.zfs.pool.trim.rate.bytespersec | integer bytes/s | 1572864 | 65536 | 4294967295 (max uint32) | average trim rate of each disk in the persist pool on EVE-k ZFS nodes, so a pool of N disks trims at up to N times this; a change is applied to a trim in progress |
| storage.longhorn.disk.reserved.gigabytes | integer GB | 2 | 0 | 1048576 | per-disk storage reserved by Longhorn on the local node; overrides Longhorn's default 25% reservation. 0 sets storageReserved to 0 bytes (no reservation). 1048576 disables EVE's override, leaving Longhorn's current value in place |
| storage.longhorn.snapshot.cron | cron string | `0 0 * * *` | - | - | cron schedule for Longhorn recurring snapshots; empty string disables. Snapshots bound delta rebuilds after node power loss to writes since the last snapshot. Default daily at midnight UTC. Standard 5-field cron syntax. EVE-k only. |
| storage.longhorn.node-drain-policy | string | `block-for-eviction-if-contains-last-replica` | - | - | Longhorn cluster-wide node-drain-policy setting. Controls whether a node drain is permitted when the node holds Longhorn replicas. Valid values: `block-for-eviction`, `block-for-eviction-if-contains-last-replica`, `allow-if-replica-is-stopped`, `always-allow`. EVE-k only. |
| storage.apps.ignore.disk.check | boolean | false | - | - | Ignore disk usage check for Apps. Allows apps to create images bigger than available disk |
| timer.appcontainer.stats.interval | integer in seconds | 300 (5 minutes) | 1 | 4294967295 (max uint32) | collect application container stats |
| timer.vault.ready.cutoff | integer in seconds | 300 (5 minutes) | 60 (1 minute) | 4294967295 (max uint32) | reboot after inaccessible vault |
| maintenance.mode | "enabled" or "disabled" | none | - | - | don't run applications etc |
| airgap.mode | "enabled" or "disabled" | none | - | - | Enable when the device is expected to operate without connectivity to the main controller and is instead managed locally via the LOC (Local Operator Console) |
| force.fallback.counter | integer | 0 | 0 | 4294967295 (max uint32) | forces fallback to other image if counter is changed |
| newlog.allow.fastupload | boolean | false | - | - | allow faster upload gzip logfiles to controller |
| memory.apps.ignore.check | boolean | false | - | - | Ignore memory usage check for Apps |
| memory.eve.limit.bytes | integer bytes | base.ClampToUint32(eveMemoryLimitInBytes) | base.ClampToUint32(eveMemoryLimitInBytes) | 4294967295 (max uint32) | deprecated; use memory.eve.limit.MiB instead. This legacy value is limited to 4GB and still has higher priority for backward compatibility |
| memory.eve.limit.MiB | integer MiB | eveMemoryLimitInMiB | eveMemoryLimitInMiB | 4294967295 (max uint32) | memory limit reserved for EVE in MiB, rounded up from the detected byte limit |
| memory.vmm.limit.MiB | integer | 0 | 0 | 1073741824 (1 PiB) | Manually override how much overhead is allocated for each running VMM |
| gogc.memory.limit.bytes | integer | 0 | 0 | 4294967295 (max uint32) | Golang runtime soft memory limit, see details in API doc ["https://pkg.go.dev/runtime/debug#SetMemoryLimit"] |
| gogc.percent | integer | 100 | 0 | 500 | Golang runtime garbage collector target percentage, see details in API doc ["https://pkg.go.dev/runtime/debug#SetGCPercent"] |
| gogc.forced.interval.seconds | integer in seconds | 10 | 0 | 1000 | minimum interval of forced execution of the GC. Forced GC is disabled when interval is set to 0 |
| gogc.forced.growth.memory.MiB | integer in Mbytes | 50 | 10 | 1024 | minimum allocated memory in MiB required for the next GC execution |
| gogc.forced.growth.memory.percent | integer | 20 | 5 | 300 | minimum allocated memory percentage from last reclaim required for the next GC execution |
| newlog.gzipfiles.ondisk.maxmegabytes | integer in Mbytes | 2048 | 10 | 4294967295 (max uint32) | the quota for keepig newlog gzip files on device |
| process.cloud-init.multipart | boolean | false | - | - | help VMs which do not handle mime multi-part themselves |
| netdump.enable | boolean | true | - | - | enable publishing of network diagnostics (as tgz archives to /persist/netdump) |
| netdump.topic.preonboard.interval | integer in seconds | 3600 (1 hour) | 60 (1 minute) | 4294967295 (max uint32) | how frequently (in seconds) can be netdumps of the same topic published while device is not yet onboarded |
| netdump.topic.postonboard.interval | integer in seconds | 86400 (1 day) | 60 (1 minute) | 4294967295 (max uint32) | how frequently (in seconds) can be netdumps of the same topic published after device has been onboarded |
| netdump.topic.maxcount | integer | 10 | 1 | 4294967295 (max uint32) | maximum number of netdumps that can be published for each topic. The oldest netdump is unpublished should a new netdump exceed the limit. |
| netdump.downloader.with.pcap | boolean | false | - | - | include packet captures inside netdumps for download requests. However, even if enabled, TCP segments carrying non-empty payload (i.e. content which is being downloaded) are excluded and the overall PCAP size is limited to 64MB. |
| netdump.downloader.http.with.fieldvalue | boolean | false | - | - | include HTTP header field values in captured network traces for download requests (beware: may contain secrets, such as datastore credentials). |
| network.switch.enable.arpsnoop | boolean | true | - | - | enable ARP Snooping on switch Network Instances |
| network.switch.arpsnoop.expiry | integer (seconds) | 600 | 5 | 86400 | how long an IP address learned from ARP packets (ARP snooping on switch Network Instances) is still reported as assigned to an application interface after the last ARP packet carrying this address was seen. When the time passes, EVE only stops reporting the address (it is not removed from the application), until another ARP packet with the address is seen. Applications which send ARP packets less often than this will have the address repeatedly dropped from and re-added to the reported IP assignments, in which case the value should be increased. |
| wwan.query.visible.providers | bool | false | - | - | enable to periodically (once per hour) query the set of visible cellular service providers and publish them under WirelessStatus (for every modem) |
| network.local.legacy.mac.address | bool | false | - | - | enables legacy MAC address generation for local network instances for those EVE nodes where changing MAC addresses in applications will lead to incorrect network configuration |
| goroutine.leak.detection.threshold | integer | 5000 | 1 | 4294967295 (max uint32) | Amount of goroutines, reaching which will trigger leak detection regardless of growth rate. |
| goroutine.leak.detection.check.interval.minutes | integer (minutes) | 1 | 1 | 4294967295 (max uint32) | Interval in minutes between the measurements of the goroutine count. |
| goroutine.leak.detection.check.window.minutes | integer (minutes) | 10 | 10 | 4294967295 (max uint32) | Interval in minutes for which the leak analysis is performed. It should contain at least 10 measurements, so no less than 10 × goroutine.leak.detection.check.interval.minutes. |
| goroutine.leak.detection.keep.stats.hours | integer (hours) | 24 | 1 | 4294967295 (max uint32) | Amount of hours to keep the stats for leak detection. We keep more stats than the check window to be able to react to settings with a bigger check window via configuration. |
| goroutine.leak.detection.cooldown.minutes | integer (minutes) | 5 | 1 | 4294967295 (max uint32) | Cooldown period in minutes after the leak detection is triggered. During this period, no stack traces are collected; only warning messages are logged. |
| kubernetes.drain.timeout | integer | 24 | 1 | 4294967295 (max uint32) | hours to allow kubernetes to drain a node |
| drain.skip.k8sapinotreachable.timeout | integer in seconds | 300 (5 minutes) | 1 | 4294967295 (max uint32) | how long the drain request handler retries the Kubernetes API before declaring the node unavailable and continuing device operations |
| kubernetes.drain.allnodes.config.multiple | integer | 2 | 1 | 1000 | multiplier applied to timer.config.interval to derive the cluster-wide simultaneous-drain detection window; increase if nodes fetch config at widely staggered intervals |
| kubernetes.drain.quorum.wait.timeout | integer in seconds | 3600 (1 hour) | 1 | 4294967295 (max uint32) | how long a node drain waits in total, first for another node to be Ready and schedulable before it evicts the workloads, then for etcd to keep quorum without this node; when it runs out the reboot, shutdown or update continues anyway |
| k3s.config.override | string | "" | - | - | Base64-encoded K3s config override. Config merge behavior follows K3s config file rules. |
| k3s.version | string | "" | - | - | User override for K3s version; takes priority over the EVE-OS baseos-defined K3s version. |
| kubernetes.vmi.deschedule.events | string | "" | - | - | Comma-separated list of events that trigger VMI descheduling, which moves apps back to their designated node. Opt-in in a cluster of three or more nodes: when empty (default), no event-driven descheduling is performed. In a 2-node HA cluster (one with a witness), this setting can be left unset: `periodic` is always enabled there, and since it also moves apps back after a reboot, `boot` is not needed; see [EVE-K-2-NODE-HA.md](EVE-K-2-NODE-HA.md). Events: `boot`: once after this node boots and Kubernetes is ready, the apps designated to this node that run on another node are moved back to it. Not triggered by a node that returns without rebooting, e.g. after a network outage. `periodic`: this node checks periodically whether an app designated to it runs on another node, and moves it back once this node has been ready to receive apps for `kubernetes.vmi.deschedule.periodic.settle`; this also covers a return without a reboot, and an app designated to this node while it runs elsewhere. |
| kubernetes.vmi.deschedule.periodic.settle | integer in seconds | 180 (3 minutes) | 10 | 86400 (1 day) | how long this node must have been ready to receive apps before the `periodic` event of kubernetes.vmi.deschedule.events moves the apps designated to it back, and the minimum time between two such moves, so that a node that keeps failing does not pull apps back and forth, each move restarting them. If a move does not leave the app on its designated node, for example because that node lacks room and the app is scheduled elsewhere again, each further attempt waits twice as long as the one before, up to one hour. A shorter period returns apps to their designated node sooner. |
| cluster.dnid.backupnode.threshold | integer | 600 | 60 | 86400 | seconds an app's designated node must have been unhealthy before another cluster node may act on that app's config via Activate, Deactivate, Delete, Purge, Restart. The effective delay adds the Kubernetes node-monitor grace period, and is floored at the `eve-app-op` lease duration, so a value below that lease is bounded by lease handover rather than by this setting. This is not linked to failover or failback, the latter of which is controlled via kubernetes.vmi.deschedule.events. |
| memory-monitor.enabled | boolean | false | - | - | Enable external memory monitoring and memory pressure events handling |
| internal-memory-monitor.store.enabled | boolean | true | - | - | Enable Internal Memory Monitor (IMM) data collection and CSV storage. When enabled, the watcher service collects memory metrics (Go heap and RSS) at regular intervals and stores them in /persist/memory-monitor/output/memory_usage.csv for analysis and debugging of potential memory leaks |
| internal-memory-monitor.analyze.enabled | boolean | true | - | - | Enable Internal Memory Monitor (IMM) leak detection analysis. When enabled, IMM analyzes collected memory metrics using statistical methods (Theil-Sen slope, Pearson/Spearman correlation) to detect memory growth patterns and compute leak scores. Requires internal-memory-monitor.store.enabled to be true |
| log.dedup.window.size | integer | 0 | 0 | 4294967295 (max uint32) | The size of the log deduplicator's sliding window (in number of messages). See logging [docs](LOGGING.md#log-filtering-counting-and-deduplication) for details. If the window size is set to 0 (default), no deduplication is performed. |
| log.count.filenames | string | "" | - | - | Comma-separated list of log's filenames to be counted and logged once instead of logging them every time. Example `/my-pkg/main.go:123,/other-pkg/code.go:42`. Empty string `""` doesn't filter anything out, however a single comma `","` will filter out all entries that don't have a filename field set (e.g. logs not coming from components written in Golang). See logging [docs](LOGGING.md#log-filtering-counting-and-deduplication) for details. |
| log.filter.filenames | string | "" | - | - | Comma-separated list of log's filenames to be filtered out. Example `/my-pkg/main.go:123,/other-pkg/code.go:42`. Empty string `""` doesn't filter anything out, however a single comma `","` will filter out all entries that don't have a filename field set (e.g. logs not coming from components written in Golang). See logging [docs](LOGGING.md#log-filtering-counting-and-deduplication) for details. |
| vector.enabled | boolean | true | - | - | Enable Vector service for advanced log filtering and transformations. |
| vector.config | string | "" | - | - | Full base64-encoded configuration file for Vector in YAML format. See the [default config](../pkg/vector/etc/vector.yaml) for examples. Please only change the transforms and don't touch the sources and sinks. |
| msrv.prometheus.metrics.rps | integer | 1 | 1 | 4294967295 (max uint32) | The maximum number of requests per second (RPS) for the Prometheus metrics endpoint. |
| msrv.prometheus.metrics.burst | integer | 10 | 1 | 4294967295 (max uint32) | The maximum burst size for the Prometheus metrics endpoint. |
| msrv.prometheus.metrics.idletimeout.seconds | integer | 240 (4 minutes) | 1 | 4294967295 (max uint32) | The idle timeout in seconds for the Prometheus metrics endpoint. If the connection is idle for this duration, the limit is reset. |
| edgeview.authen.publickey | string | "" | - | - | Specifies SSH public keys for Edgeview client command authentication. The user must provide the path to the SSH private key in the client script, and the device verifies the command using one of the configured public keys. Separate multiple public keys with newline characters. |
| wwan.modem.recovery.watchdog | boolean | false | - | - | Enable watchdog for cellular modems. If a modem firmware crashes and fails to recover, the device will automatically reboot. |
| wwan.modem.recovery.reload.drivers | boolean | false | - | - | If a modem firmware crashes and fails to recover, EVE will attempt to reload the MBIM/QMI/MHI drivers as a recovery step. This occurs before the watchdog mechanism is triggered (if enabled). |
| wwan.modem.recovery.restart.modemmanager | boolean | false | - | - | If a modem firmware crash occurs and ModemManager fails to properly recognize or manage the restarted modem, EVE will attempt to restart ModemManager as a recovery step. This occurs before the watchdog mechanism is triggered (if enabled) and can be combined with driver reload recovery mechanism. |
| diag.probe.remote.http.endpoint | string | `www.google.com` | - | - | Remote endpoint hostname or IP address queried over HTTP to assess the state of network connectivity whenever the controller is not reachable. Used only for diagnostics (no functional impact). Set to an empty string to disable. |
| diag.probe.remote.https.endpoint | string | `www.google.com` | - | - | Remote endpoint hostname queried over HTTPS to assess the state of network connectivity whenever the controller is not reachable. IP addresses are not accepted. Used only for diagnostics (no functional impact). Set to an empty string to disable. |
| app.enable.tcp.mss.clamping | bool | true | - | - | Configuration property that enables EVE to automatically adjust (clamp) the TCP MSS on forwarded application traffic to match the path MTU, preventing fragmentation and connectivity issues on lower-MTU links. |
| scep.retry.interval | timer in seconds | 300 (5 minutes) | 60 (1 minute) | 3600 (1 hour) | Interval between retry attempts for certificates that previously failed to enroll/renew or returned PENDING from the SCEP server. |
| pnac.dhcp.reacquire.max.retries | integer | 4 | 0 | 8 | Maximum number of DHCP reacquire retries after a PNAC (802.1X) port authentication state change. When the network switch reassigns the port to a different access VLAN, EVE retries with exponential backoff (2s, 4s, 8s, ...) until the IP subnet changes or the retry limit is reached. Setting this value to 0 disables DHCP reacquire. |
| dhcp.enable.vendorclassid | bool | true | - | - | Enables sending the DHCP Vendor Class Identifier (Option 60) to identify the device as EVE OS. This allows networks or DHCP servers to apply policies such as VLAN assignment or granting access to the EVE controller. Some badly configured DHCP servers may reject unknown vendor class IDs. Setting this to false disables sending the vendor class ID. |
| igpu.gop | string | "" | - | - | Filename (basename only) of a proprietary Intel GOP Option ROM placed under `/persist/vault/gop/`. Used for Intel iGPU passthrough to provide a pre-OS UEFI framebuffer. Empty (default) or a missing file falls back to the bundled open-source `igd.rom` (IgdAssignmentDxe only — OS display works but no pre-OS framebuffer). Path separators, `..`, and absolute paths are rejected to prevent directory traversal. See [INTEL-IGPU-PASSTHROUGH.md](INTEL-IGPU-PASSTHROUGH.md) for details. |
| debug.enable.efi | boolean | false | - | - | When true, attaches an `isa-debugcon` device at I/O port 0x402 to each KVM guest, writing OVMF/EDK2 `DEBUG()` output to `/run/hypervisor/kvm/<domain>/efi-debug.log`. Only produces useful output with a `TARGET=DEBUG` OVMF build (default is `TARGET=RELEASE` which compiles `DEBUG()` macros out). Primary diagnostic for iGPU passthrough GOP failures. |
| debug.qemu.process.core | boolean | true | - | - | When true (default), if a KVM guest's qemu process dies on a fatal signal (SIGBUS/SIGSEGV/SIGABRT) the host kernel writes a bounded process core; pillar compresses it (zstd) into the encrypted vault under `/persist/vault/qemu-trace/<uuid>/` and rotates it. See [QEMU-CRASH-DEBUGGING.md](QEMU-CRASH-DEBUGGING.md). |
| debug.qemu.guest.core | boolean | true | - | - | When true (default), if a KVM guest enters `internal-error` (e.g. `KVM_RUN -EFAULT`), pillar captures the guest's physical RAM as an ELF core (`dump-guest-memory`), compresses it (zstd) into the encrypted vault, and rotates it. |
| debug.qemu.process.core.guest.ram | boolean | false | - | - | When true, includes the guest's RAM in the qemu process core (`dump-guest-core = on`). Off by default: it makes the core as large as the VM's RAM and can hold guest secrets; the guest RAM is already captured far more cheaply by the guest core (`debug.qemu.guest.core`). Note the process core is capped at ~1 GiB (`RLIMIT_CORE`), so on a VM with more RAM this core is truncated — use the guest core for full guest RAM. |
| debug.qemu.pause.on.crash | boolean | false | - | - | When true, on a guest `internal-error` domainmgr keeps qemu alive and freezes the domain (BROKEN, held) for live inspection instead of tearing it down, until an operator releases it or a ~30 min timeout expires. An opt-in inspection aid on top of the always-on guest-core dump; pair with `debug.qemu.gdb`. |
| debug.qemu.gdb | boolean | false | - | - | When true, each KVM guest exposes a gdb stub on a per-domain UNIX socket at `/run/hypervisor/kvm/<domain>/gdb` for live vCPU/memory inspection (especially with `debug.qemu.pause.on.crash`). Off by default. |
| debug.qemu.trace.events | string | "" | - | - | Comma-separated qemu trace-event names/globs and/or `@<preset>` macros (`@iommu`, `@barmap`, `@vfio`) to enable per-VM. Writes a binary simpletrace log to `/persist/vault/qemu-trace/<domain>.<ts>.trace`. Empty (default) disables tracing. See [QEMU-CRASH-DEBUGGING.md](QEMU-CRASH-DEBUGGING.md). |
| debug.qemu.igpu.no.mmap | boolean | false | - | - | When true, adds `x-no-mmap=on` to the Intel iGPU vfio-pci device so every BAR access traps into qemu instead of being mmap'd direct to hardware. Debug aid: makes the guest's iGPU MMIO writes visible in the qemu trace (`debug.qemu.trace.events`). Large performance cost; off by default. Only affects the iGPU device. |

## Local Profile Server (LPS) intervals

| Name | Type | Default | Min Value | Max Value | Description |
| ---- | ---- | ------- | --------- | --------- | ----------- |
| timer.lps.profile.interval | integer in seconds | 60 (1 minute) | 3 | 3600 (1 hour) | how frequently EVE fetches the local profile from the Local Profile Server (LPS) |
| timer.lps.radio.interval | integer in seconds | 5 | 3 | 3600 (1 hour) | how frequently EVE POSTs radio status to LPS and fetches radio silence configuration |
| timer.lps.appinfo.interval | integer in seconds | 60 (1 minute) | 3 | 3600 (1 hour) | how frequently EVE POSTs application info to LPS and fetches application commands |
| timer.lps.devinfo.interval | integer in seconds | 60 (1 minute) | 3 | 3600 (1 hour) | how frequently EVE POSTs device info to LPS and fetches device commands |
| timer.lps.network.interval | integer in seconds | 60 (1 minute) | 3 | 3600 (1 hour) | how frequently EVE POSTs network configuration to LPS and fetches locally-made network configuration |
| timer.lps.appbootinfo.interval | integer in seconds | 60 (1 minute) | 3 | 3600 (1 hour) | how frequently EVE POSTs application boot info to LPS and fetches boot configuration |

Note: when an LPS endpoint responds with HTTP 404 (the endpoint is not implemented by
the deployed LPS application), EVE overrides the configured interval with a longer
backoff — 1 hour for most endpoints, 5 minutes for the radio endpoint — to avoid
unnecessary traffic. The configured interval resumes automatically if the LPS address
changes or if LPS starts implementing the endpoint.

## Log levels

Log level can be set for four different components of EVE: EVE microservices, syslog, kernel, and TUI monitor application. Logs for TUI monitor are not sent to the controller and only available locally on the device.
The log levels set this way are used to control the verbosity of the logs produced by the corresponding components.
All logs produced this way will be saved locally in /persist/newlog/keepSentQueue/ directory and will be subject to rotation based on the max total size of stored logs.

Due to implementation specifics, there are two different sets of log levels that can be set: logrus and syslog levels.
Logrus levels are used by the EVE microservices, while syslog levels are used by syslog and kernel.

* the logrus levels are as follows: panic, fatal, error, warning, info, debug, and trace ["https://pkg.go.dev/github.com/sirupsen/logrus"].
* the syslog levels are as follows: emerg, alert, crit, err, warning, notice, info, debug ["https://man7.org/linux/man-pages/man3/syslog.3.html"].

Additionally all log levels can be set to "none" to disable logging for the corresponding component or to "all" to enable all log levels.

Furthermore, the "remote" log levels control which subset of the generated logs are sent to the controller.
A corresponding "remote" log level can be set for each of the three components: EVE microservices, syslog, and kernel.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| debug.default.loglevel | string | info | default level of logs produced by EVE microservices. Can be overwritten by agent.*agentname*.debug.loglevel. Uses logrus log levels as described here ["https://pkg.go.dev/github.com/sirupsen/logrus"]: panic, fatal, error, warning, info, debug and trace. |
| debug.default.remote.loglevel | string | info | default level of logs sent by EVE microservices to the controller. Can be overwritten by agent.*agentname*.debug.remote.loglevel. Uses logrus log levels as described here ["https://pkg.go.dev/github.com/sirupsen/logrus"]: panic, fatal, error, warning, info, debug and trace. |
| debug.syslog.loglevel | string | info | level of the produced syslog messages. System default loglevel string representation should be used as described here ["https://man7.org/linux/man-pages/man3/syslog.3.html"]: emerg, alert, crit, err, warning, notice, info, debug. |
| debug.syslog.remote.loglevel | string | info | level of the syslog messages sent to the controller. System default loglevel string representation should be used as described here ["https://man7.org/linux/man-pages/man3/syslog.3.html"]: emerg, alert, crit, err, warning, notice, info, debug. |
| debug.kernel.loglevel | string | info | level of the produced kernel log messages. System default loglevel string representation should be used as described here ["https://man7.org/linux/man-pages/man3/syslog.3.html"]: emerg, alert, crit, err, warning, notice, info, debug. |
| debug.kernel.remote.loglevel | string | info | level of the kernel log messages sent to the controller. System default loglevel string representation should be used as described here ["https://man7.org/linux/man-pages/man3/syslog.3.html"]: emerg, alert, crit, err, warning, notice, info, debug. |
| debug.tui.loglevel | string | info | Set log level for EVE Text UI (TUI) monitor. Possible values are "OFF", "ERROR", "WARN", "INFO", "DEBUG", "TRACE" and are case insensitive |

In addition, there can be per-agent settings to overwrite the default log level set for EVE microservices.
These use the same log levels as the default log level settings (logrus).
The per-agent settings begin with "agent.*agentname*.*setting*":

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| agent.*agentname*.debug.loglevel | string | "" | if set overrides debug.default.loglevel for this particular agent (Legacy setting debug.*agentname*.loglevel still supported) |
| agent.*agentname*.debug.remote.loglevel | string | "" | if set overrides debug.default.remote.loglevel for this particular agent (Legacy setting debug.*agentname*.remote.loglevel) |

Right now the following agents support per-agent log level settings:

* newlogd
* wwan
* nodeagent
* downloader
* tpmmgr
* client
* vcomlink
* executor
* vaultmgr
* baseosmgr
* zedagent
* verifier
* wstunnelclient
* zfsmanager
* zedkube
* ledmanager
* faultinjection
* zedmanager
* nim
* loguploader
* watcher
* volumemgr
* zedrouter
* msrv
* domainmgr
* diag
* scepclient
