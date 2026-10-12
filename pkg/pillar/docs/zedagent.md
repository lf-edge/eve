# zedagent Microservice

`zedagent` is a central microservice responsible for retrieving, parsing and validating
the edge-node configuration and orchestrating communication with the controller, LOC
(Local Operator Console) and LPS (Local Profile Server).

## Responsibilities

- **Device configuration management**
  - Retrieves, parses, and validates edge-node configuration.
  - Periodically fetches device configuration from the cloud controller.
  - If the controller is unreachable and LOC is configured, attempts to fetch
    the configuration from LOC.
  - Publishes device configuration through pubsub to other microservices,
    split into logical parts, e.g.:
    - `DevicePortConfig` – networking configuration
    - `AppInstanceConfig` – application configuration
    - `NetworkInstanceConfig` – network instance configuration
    - `VolumeConfig` – volume configuration
    - etc.
  - Other microservices subscribe to the parts they are responsible for and apply
    configuration changes.

- **Information and metrics publishing**
  - zedagent subscribes to status, info, and metrics messages from other microservices,
    aggregates the relevant data, converts them to the appropriate protobuf messages,
    and publishes them to the controller and, if configured, to the LOC.
  - Runs separate Go routines (tasks) to publish info messages on change:
    - Device info
    - Network instance info
    - Volume info
    - App info
    - etc.
  - Publishes metrics such as resource utilization, packet counters, etc.

- **Certificate management**
  - Runs a Go routine to periodically fetch the latest controller certificate.
  - Also fetches certificates whenever signature verification fails, potentially
    indicating that the local copy of certificates is obsolete.

## Local Profile Server (LPS) Support

`zedagent` contains a component called **LocalCmdAgent**, which manages interaction
with LPS. Key points:

- LPS typically runs as an application on the same edge-node (see [LPS documentation](../../../docs/LPS.md)).
- `LocalCmdAgent` periodically performs a GET request to fetch the current local profile
  override from LPS (which determines the subset of applications to activate).
- `LocalCmdAgent` periodically publishes info messages to LPS:
  - Device info
  - App info
  - Wireless info
  - Location
- LPS may respond with commands to be executed locally:
  - Enable or disable radio silence
  - Reboot app / edge-node
  - Purge app
  - Shutdown applications
  - Device Power-off
  - Collect debug information (`collect-info.sh`)
- `LocalCmdAgent` checks the received LPS token, timestamps (if used in the given LPS endpoint),
  and calls `Apply*` methods on `zedagent`.
- `zedagent` publishes updated configuration via pubsub to the microservices responsible
  for applying the changes.
- Status messages are received back through pubsub, which `LocalCmdAgent` monitors to report
  operation success/failure to LPS.

```text
┌────────────────┐   LPS config (URL, token)    ┌──────────┐  publish info, status  ┌───────┐
│    zedagent    │ ───────────────────────────► │ LocalCmd │ ─────────────────────► │  LPS  │
│ (microservice) │                              │  Agent   │                        │ (App) │
│                │    Apply profile, commands   │          │  get profile, commands │       │
└───────┬────────┘ ◄─────────────────────────── └──────────┘ ◄───────────────────── └───────┘
        │                                            ▲
        │ publish controller config                  │
        │ merged with local config                   │ status reported from microservices
        │                                            │ handling the local commands
        ▼                                            │
┌────────────────┐                                   │
|     pubsub     |───────────────────────────────────┘
└────────────────┘
```

## Startup Sequence

`zedagent` performs a strictly ordered, gate-based initialization before entering its
main event loop. Each gate blocks until a prerequisite is satisfied so that later stages
always have a consistent view of device state.

1. **Hardware inventory** – collected before any config is applied so the reported
   hardware info is not affected by config-driven device changes (e.g., vfio-pci
   assignments). `domainmgr` enforces this by waiting for `PhysicalIOAdapterList`
   from `zedagent` before binding any device.
2. **Global config initialization** – subscribes to `OnboardingStatus` from
   `zedclient` (so that the device UUID, if the device was already onboarded, is known
   before any config item is parsed - see [Config Source Hierarchy](#config-source-hierarchy)),
   then looks for a saved checkpoint in `/persist/checkpoint/`. If absent, tries
   `/config/bootstrap-config.pb`, then `/config/GlobalConfig`, and finally falls back
   to the compiled-in defaults from `types.DefaultConfigItemValueMap()`. The resolved
   config is immediately published to pubsub so all agents start with correct settings.
3. **Publications created** – all pubsub publications are registered before any
   subscription is activated, ensuring downstream agents never race against a missing
   publisher.
4. **Onboarding gate** – blocks until the device UUID is known from
   `OnboardingStatus`. Until this gate releases, `zedagent` itself does
   not contact the controller; `zedclient` performs an unauthenticated controller-cert
   fetch (against `/api/v2/edgedevice/certs` with a nil UUID) as part of the
   onboarding handshake.
5. **Controller client initialized** – TLS context and device UUID are now available to
   construct authenticated HTTP requests.
6. **Post-onboard subscriptions activated** – all 45+ subscriptions to other
   microservices are set up now that the controller client has a device UUID and TLS
   context, so subsequent info/metric publishes can be authenticated.
7. **NodeAgentStatus gate** – waits for the first `NodeAgentStatus` from `nodeagent` to
   populate reboot reason, reboot counter, and related fields before the first config
   fetch (some config fetch decisions depend on boot reason).
8. **Cipher module initialized** – sets up the cipher context used for config
   decryption.
9. **GlobalConfig gate** – waits for the GlobalConfig to arrive via self-subscription,
   confirming the publish round-tripped through pubsub and that log levels and timers
   are set before any periodic tasks start.
10. **Zboot gate** – waits for `ZbootStatus` from `baseosmgr` before fetching config,
    avoiding config application during an active OTA update where the system may be
    in a transitional state.
11. **DeviceNetworkStatus gate** – waits for `DeviceNetworkStatus` from `nim`
    confirming at least one working uplink before attempting any outbound HTTP requests.
12. **Goroutines started** – see [Goroutine Architecture](#goroutine-architecture).
13. **Main event loop** – `mainEventLoop()` runs indefinitely, dispatching pubsub events
    to their handlers.

## Goroutine Architecture

After the startup gates complete, `zedagent` runs the following long-lived goroutines
in addition to the main event loop. `mainEventLoop()` is a single `select` over the
post-onboard subscription change channels and the watchdog ticker. It dispatches each
pubsub change to its handler (e.g., status/metric updates from sibling microservices)
and, when `DeviceNetworkStatus` indicates connectivity has returned, kicks the
dedicated tasks via their trigger channels. The loop itself owns no periodic timers;
all periodic work lives in the tasks below.

| Goroutine | Purpose |
|---|---|
| `configTimerTask` | Periodically fetches device config from controller (and LOC if needed); backs up config after stable period. |
| `deviceInfoTask` | Sends `ZInfoDevice` to controller/LOC when triggered via `triggerDeviceInfo` channel. |
| `objectInfoTask` | Sends per-object info (`ZInfoApp`, `ZInfoNetworkInstance`, `ZInfoVolume`, etc.) to controller when triggered via `triggerObjectInfo` channel. |
| `flowlogTask` | Drains the `flowlogQueue` channel and sends `AppFlowLog` messages to the controller. |
| `hardwareInfoTask` | Sends `ZInfoHardware` (hardware inventory) to controller when triggered via `triggerHwInfo` channel. |
| `metricsAndInfoTimerTask` | Periodically calls `publishMetrics` to send `ZMetricMsg` to controller; also triggers periodic device info republish. |
| `hardwareHealthTimerTask` | Periodically collects SMART data and sends `ZMetricHardwareHealth` to controller. |
| `locationTimerTask` | Periodically sends `ZInfoLocation` to controller and to any configured app. |
| `ntpSourcesTimerTask` | Periodically sends NTP source status to controller. |
| `kubeClusterInfoTask` | (Kubevirt only) Sends `ZInfoKubeCluster` to controller when triggered. |
| `kubeClusterUpdateStatusTask` | (Kubevirt only) Sends cluster update status to controller when triggered. |
| `controllerCertsTask` | Periodically fetches controller certificates; also triggered on signature verification failure. |
| `edgeNodeCertsTask` | Publishes edge-node certificates (device cert, attestation cert, etc.) to the controller. |
| `attestModuleStart` tasks | Run the remote attestation FSM: request nonce → send quote → receive encrypted escrow. |
| `parseSMARTData` | One-shot goroutine that parses SMART data from disk devices at startup. |
| `localCmdAgent.RunTasks` | Handles LPS polling and local command processing. |

### Trigger-channel pattern

Info-publishing goroutines (`deviceInfoTask`, `objectInfoTask`, etc.) are driven by
buffered channels of capacity 1.  The main event loop and other goroutines write to
these channels via helper functions (`triggerPublishDevInfo`,
`triggerPublishAllInfo`, etc.) rather than publishing directly.  Because the channel
capacity is 1, multiple rapid triggers coalesce into a single publish, avoiding
redundant messages to the controller during bursty config changes.

## Config Fetch Flow

```text
configTimerTask (periodic ticker)
  └─► getLatestConfig
        ├─► requestConfigByURL (controller)
        │     └─► HTTP GET /api/v2/edgedevice/config
        │           └─► inhaleDeviceConfig
        │                 ├─► validate UUID / epoch
        │                 └─► parseConfig
        │                       ├─► parseAppInstanceConfig  ──► pubAppInstanceConfig
        │                       ├─► parseNetworkInstanceConfig ► pubNetworkInstanceConfig
        │                       ├─► parseVolumeConfig        ──► pubVolumeConfig
        │                       ├─► parseBaseOS              ──► pubBaseOsConfig
        │                       ├─► parseDatastoreConfig     ──► pubDatastoreConfig
        │                       ├─► parseConfigItems         ──► pubGlobalConfig
        │                       └─► ... (other sub-parsers)
        └─► requestConfigByURL (LOC, if needRequestLocConfig)
```

Key behaviours:

- **No-change detection** – each `ConfigRequest` echoes the last-seen `ConfigHash`
  (`handleconfig.go:1107`). The controller can short-circuit by returning HTTP 304
  Not Modified, in which case nothing is parsed (`handleconfig.go:844`). If a fresh
  response does arrive, `computeConfigSha` compares the new top-level hash with the
  previous one; if unchanged, parsing is skipped. When the top-level hash changes,
  per-section hashes in `parseconfig.go` (e.g., `baseOSPrevConfigHash`,
  `networkConfigPrevConfigHash`) determine which sub-configs are reparsed and
  republished.
- **Config backup** – after `MintimeUpdateSuccess` has elapsed since the last config
  change without any error, the config is backed up to
  `/persist/checkpoint/lastconfig.bak`.
- **Retry/backoff** – failed fetches are retried with exponential backoff. Each tick
  of the config fetch timer is drawn uniformly from `[0.3, 1.0] × ConfigInterval`
  (`handleconfig.go:500`), spreading fleet-wide fetches to avoid a thundering herd.
- **Epoch change** – info publishing is normally driven by status changes from
  sibling microservices. When the controller increments its epoch counter, `zedagent`
  forces a republish of all info messages (subject to per-object suppression flags
  such as `NoUploadStatsToController`) so the controller has a fresh snapshot of
  device state.

## Config Source Hierarchy

`zedagent` processes configuration from four possible sources:

| Source | Description | When applied |
|---|---|---|
| **Controller** | Fetched periodically over HTTPS from the cloud controller. | Runtime (primary) |
| **LOC** (Local Operator Console) | Fetched when the controller is unreachable and `LOCConfig` is active; provides a compound config. | Runtime (fallback) |
| **Saved config** | `/persist/checkpoint/lastconfig` – the last successfully applied config; loaded at boot before the controller is first reached, and ignored once a controller response has arrived. | Boot only |
| **Bootstrap config** | Signed `BootstrapConfig` protobuf placed in the image at `/config/bootstrap-config.pb`; used on first boot when no saved config exists. Controller certificate chain is verified before accepting it. | First boot only |

The `GlobalConfig` (config items / tunable parameters) follows a similar but
separate path: the compiled-in defaults from `types.DefaultConfigItemValueMap()`
(see `types/global.go`) are the baseline; `/config/GlobalConfig`, if present, acts
as a factory/installation override; the controller can override individual items via
the `ConfigItems` section of the device config; and LOC may further override on top.

`debug.enable.usb`, `debug.enable.vga` and `debug.enable.console` have two defaults:
true until the device is onboarded, so that new hardware can be brought up with a
keyboard and monitor, and false (the controller's default) from then on. Which one
applies depends only on the onboarding status, not on where the config items came
from: the checkpoint parsed at boot, bootstrap config, saved config and the live
controller all yield false for an onboarded device unless an item sets the value.
`parseConfigItems` skips an unchanged item list, but only as long as the default in
effect is unchanged too, so the first controller config after onboarding is applied
even when its items are identical to those parsed before.

## Deferred Queue Mechanism

Outbound info/metric/attestation objects are queued by identity rather than as
independent HTTP requests. Each entry in the deferred queue is keyed by an object
identifier (e.g. `appInfo:<uuid>`); enqueuing a fresh version of an already-queued
object overwrites the previous payload in place (`controllerconn/deferred.go:344`),
so the controller always sees the latest state even if many updates arrived while
the link was down. This decouples the event loop from network latency and handles
connectivity gaps. `zedagent` maintains three deferred queues:

| Queue | Policy | Used for |
|---|---|---|
| `deferredEventQueue` | Reliable – retried on connectivity restore; has a priority function and a sent-callback. | Info messages, attestation escrow, EdgeNodeCerts – messages that must eventually reach the controller. |
| `deferredPeriodicQueue` | Best-effort – dropped on failure without retry; no callback. | Location info, the one report published on a recurring timer where a missed one is acceptable. Metrics and hardware health do not go through a queue at all; NTP sources deliberately use the event queue so that every update is delivered. |
| `deferredLOCPeriodicQueue` | Best-effort (same as above) | Periodic publishes to LOC. |

When connectivity is restored (detected via `DeviceNetworkStatus`), the main event
loop kicks `deferredEventQueue` to flush any pending reliable messages.

"Reliable" is bounded by what the controller answers. A message on the event
queue survives connectivity loss and controller-side failures (5xx, 429), being
re-offered with a per-item backoff, but it is given up on when the controller
rejects the request itself (e.g. 400 or 404 for an object it no longer knows
about) — retrying identical bytes it has already refused would be a hot loop.
Such a drop is logged at error severity, because for the info types that reach
this queue nothing re-asserts the state later: they are published on change
only, so a lost message leaves the controller's view stale until the object
changes again. A message the controller keeps failing to accept is moved behind
its peers rather than retried first, so one object cannot hold up the reports
for all the others.

## Source File Map

| File | Responsibility |
|---|---|
| `zedagent.go` | `Run()`, `mainEventLoop()`, `initPublications()`, `initPostOnboardSubs()`; handlers for DNS, DPCL, GlobalConfig, AppInstanceStatus, NodeAgentStatus, VaultStatus, etc. |
| `handleconfig.go` | Config timer task, config fetch and parsing orchestration, bootstrap/saved-config loading, config backup, `getconfigContext`. |
| `parseconfig.go` | Protobuf parsing for all config sub-types: apps, networks, volumes, base OS, datastores, config items, device I/O, SCEP, PNAC, bonds, VLANs, disks, patch envelopes, device ops. |
| `reportinfo.go` | `deviceInfoTask`, `objectInfoTask`, `PublishDeviceInfoToZedCloud`, `PublishAppInfoToZedCloud`, and all helper encoders for `ZInfoDevice`. |
| `handlemetrics.go` | `metricsAndInfoTimerTask`, `publishMetrics`, and all metric collection helpers (disk, volume, NI, app, flow, ZFS). |
| `attesttask.go` | Remote attestation FSM: nonce, quote, escrow; `attestContext`; TPM agent and verifier implementations. |
| `handlecertconfig.go` | Controller cert fetching and caching; edge-node cert publishing; cipher context; `cipherContext`. |
| `handlenetworkinstance.go` | NI and app-network status handling; NI info/metrics publish; flow monitor and flow log. |
| `localcommand.go` | `Apply*` methods called by `LocalCmdAgent` to execute LPS/LOC commands via pubsub. |
| `handlentp.go` | NTP source timer task; chrony socket queries; NTP info publish. |
| `handlelocation.go` | Location timer task; GPS/cell location info publish to controller and apps. |
| `hardwareinfo.go` | Hardware info task; triggers `ZInfoHardware` publish. |
| `handlebaseos.go` | Base OS and zboot status handlers; signals config-restarted to baseosmgr. |
| `handlecontent.go` | Content tree config parsing and status handling. |
| `handlevolume.go` | Volume config parsing and status handling. |
| `handlecipherconfig.go` | Cipher context and cipher block parsing from controller config. |
| `parseedgeview.go` | EdgeView JWT parsing and configuration. |
| `parsepatchenvelopes.go` | Patch envelope parsing; cipher-block artifact caching. |
| `parsedisk.go` | Edge-node disk configuration parsing. |
| `parseedgenodeinfo.go` | Edge-node info fields (serial, model, product) from config. |
| `handleedgenodecluster.go` | Kubernetes cluster info and update status tasks (Kubevirt only). |
| `handlenodedrain.go` | Node drain status handling; drain-deferred config application. |
| `handlepatchenvelopes.go` | Patch envelope status handling and info publish. |
| `handleappInstMetadata.go` | App instance metadata (msrv) status handling. |
| `handleblob.go` | Blob status handling for info publish. |
| `watchdog.go` | Watchdog device detection helper. |
| `validate.go` | Config UTF-8 validation (used with `-p`/`-V` CLI flags). |
