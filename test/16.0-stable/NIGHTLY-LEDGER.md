# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2027-01-02 -- 0.0.0-16.0-stable-c114805c (run #236)](https://github.com/lf-edge/eve/actions/runs/53239115620)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/236/)

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x15a89bef1d00>: 
    failed to execute script over SSH for app e8d82fd6-a941-490a-8113-815d61133ee0: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution
    )
    {
        msg: "failed to execute script over SSH for app e8d82fd6-a941-490a-8113-815d61133ee0: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution\n)",
        err: <*ssh.ExitError | 0x15a89c56ae00>{
            Waitmsg: {status: 2, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

This confirms the exact same mechanism as before: dnsmasq forwards DNS queries upstream to `10.16.16.25` over `eth0`, which is the same interface carrying the 20% packet-loss impairment (`netem ... loss 20%`) that `TestIntermittentConnectivity`'s Phase 2 intentionally injects.

**Root cause:** `TestIntermittentConnectivity` failed because the scripted `ping http-server.test` inside the app hit a dropped DNS query/reply under the test's own intentionally injected 20% packet loss on `eth0`. Live evidence confirms this: `tc qdisc show` on the SDN shows `netem ... loss 20%` still active on `eth0` right now, and on the device, `dnsmasq.bn1.servers` shows DNS for the app's local NI is forwarded to `10.16.16.25@eth0` — the same impaired link. Since `ping` issues a single, non-retried DNS query, one dropped UDP packet under 20% loss is fully sufficient to produce exactly the observed `ping: ... Temporary failure in name resolution` / exit status 2, with no EVE/pillar defect required. The broker host is healthy (21% CPU, no swap, 75% VM memory), ruling out environment overcommit.

This is a **known, recurring issue**: the ledger records the identical signature and mechanism on `2026-12-30` (run #221) — same test, same exit status 2, same DNS-over-impaired-`eth0` explanation. A related but distinct symptom (ping exit status 1, empty stderr — DNS succeeded but zero ICMP replies) was also logged once on `2026-12-21`. Together these suggest the test's single, non-retried diagnostic probe is simply too fragile for the loss level it deliberately injects, rather than pointing to a product defect.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000421431s (excluding download) waiting for app "0ae84619-f7c1-4c6d-b187-d5d9a1e2c895" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

I have enough evidence now to write the conclusion.

**Likely root cause:** `app-1`'s container image resolve against the test registry (`192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.2`, UUID `aa6f2a95-acb0-4958-bf41-2df4d5c96f4f`) started normally at `03:44:27.523` (downloader got the datastore credential and began the resolve), then produced **zero** further log lines for the rest of the 5-minute run — no success, error, or retry. Live inspection confirms a TCP black-hole: `netstat`/`conntrack` on the device show the two resolve connections to `192.168.170.2:5000` still `ESTABLISHED` with 358 bytes stuck unacknowledged in the send queue since `03:44:27`, while a fresh `curl` to the same registry from the same device succeeds instantly (`200`, 7.7ms) — the registry is reachable, but these specific connections are silently dropped on-path. This is the **same known, recurring issue** already logged in the ledger for this exact test (`TestSwitchNIDeletedWithAppsAttached`), first seen `2026-11-23` (run #43) and recurring `2026-11-26`, `2026-11-27`, and `2026-11-29/30` — always the same signature: OCI resolve hangs forever because pillar's `zedUpload` OCI datastore path sets no end-to-end timeout on `remote.Get()`, so a stalled-but-established connection blocks the resolve indefinitely. Not a product or test-logic bug newly introduced; it's an environment/network flake against the test registry.

## [2027-01-01 -- 0.0.0-16.0-stable-c114805c (run #231)](https://github.com/lf-edge/eve/actions/runs/53079274656)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/231/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.001s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

###### Root cause

Live evidence shows downloader is alive at the OS/pubsub level but has emitted **zero** log lines of its own since the reboot: `grep -c '"source":"downloader"'` across the entire collect log and all `keepSentQueue/*.gz` chunks returns 0, even though `/run/downloader.pid` and `/run/downloader.touch` (refreshed every ~25–60s) prove its goroutine is still executing inside `Run()`'s wait loops, its pubsub sockets (`DownloaderStatus.sock`, etc.) exist, and zedagent reports a registered (if all-zero) `CipherMetrics for downloader`. Every other agent — including quiet ones like `verifier`, `baseosmgr`, `vaultmgr`, `tpmmgr` — logged normally throughout, and the logging pipeline itself is healthy right now (`watcher`/`zedagent` debug lines are still flowing live as of 03:49, 5 min past the failure), ruling out the known newlogd→vector relay stall. The config it's waiting to report (`downloader.transport.handlers=1`) is already correctly present in zedagent's published `ConfigItemValueMap`, and `DeviceNetworkStatus`/`DevicePortConfigList` show valid non-link-local addresses on all ports by `LastIPAndDNS: 03:39:45` — well inside the 5-minute budget — so a simple late-arriving-address explanation doesn't fit either. This points to downloader's own startup goroutine (the `WaitForOnboarded`/`GCInitialized`/mgmt-port-address wait chain in `pkg/pillar/cmd/downloader/downloader.go`, before it reaches `downloaderInit()` and its `Noticef("zedUpload transport handlers...")`) being stuck on something that produces no log output at all, rather than the previously-documented relay stall. The broker host itself is healthy (12% CPU, no swap, 71% memory committed), ruling out host overcommit.

This is the same test and identical failure text as the **2026-12-26 (run #201)** ledger entry, making it a known recurring failure for `TestDownloadBurstWithDeadMgmtPorts`. However, tonight's live mechanism differs from that prior analysis: in 2026-12-26 the expected log line *was* found locally (just stuck behind a dead newlogd→vector socket connection), whereas tonight the message was never logged by downloader at all, anywhere, despite a healthy logging pipeline — so while it's the same symptom/test, it looks like a distinct (and so far undocumented) underlying stall in downloader's own startup path.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2027-01-01 03:07:11.160640682 +0000 UTC
```

##### Claude's conclusion

Only `TestProfile` is in this run so far (test paused on failure, no other suites completed to compare). This is the sole failure in this run.

###### Root cause

zedbox crashed with a Go panic — `panic: send on closed channel` — on the device at `2027-01-01T03:08:23Z`, with the reboot/restart sequence visible in the live console log right after the harness applied config version 1 (fetched 03:07:13, confirm deadline 03:09:13). The watchdog detected the missing `zedbox.pid` and force-rebooted the device, with shim teardown starting at 03:09:27 — i.e., zedagent died mid-flight before it could report `LastProcessedConfig` back to the controller, which is exactly why the harness's confirmation wait timed out at the deadline. This explains why the device is currently unreachable over SSH ("no reachable endpoint for port 22") and why `collect-info` also fails — it's still mid-reboot. The broker host itself is healthy (29% CPU, 75% VM memory, no swap), ruling out host/environment contention as a trigger; this looks like a genuine pillar-side bug (an unsynchronized channel close/send race in zedbox), not an infra flake.

This does not match any prior entry in `live-ledger.md` — no earlier failure mentions a panic or "send on closed channel" — so this is a **new**, not previously recorded, failure signature for `TestProfile`. I don't have access to the actual goroutine stack trace (only the one-line panic reason surfaced by the watchdog script) since the device is still rebooting and SSH/collect-info can't reach it yet, so I can't pinpoint which goroutine/channel in zedbox triggered it.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.002324178s (excluding download) waiting for app "dc529121-dfe9-4639-9cb9-de20397b930e" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is not overcommitted for CPU (13%) and no swap, ruling out environment contention as the cause.

###### Root cause

This is the same recurring TCP black-hole bug affecting `TestFlowLog`/`TestLocalNetInstanceACLsWithFlowLog` in this suite. Live evidence on `edge-dev`:

- `ContentTreeStatus` for `acl-app-1-image` (`lfedge/evetest-ubuntu-ctr:1.0` from registry `docker://192.168.170.2:5000`) is still stuck in `State:101` (RESOLVING_TAG), unchanged since the resolve attempt began at `03:33:33.795`.
- Downloader logs show `handleResolveCreate`/`lookupResolveStatus ... not found` at `03:33:33` and then **zero** further resolve log activity for 6+ minutes, through the 5-minute test timeout.
- `/proc/net/tcp` shows two connections from the device to `192.168.170.2:5000` sitting `ESTABLISHED` with unacked send-queue data (`tx_queue=0x166`) and 11 retransmits (`0xB`) — silently black-holed.
- A fresh `curl` to the same registry from the same device succeeds instantly (200 OK, 6ms), proving the registry itself is healthy and only the existing resolve connections are stuck.
- Broker host is healthy (13% CPU, no swap used), ruling out host overcommit.

This is the identical fingerprint documented in the ledger for `TestLocalNetInstanceACLsWithFlowLog`/`TestFlowLog`: a TCP black-hole against the test registry combined with pillar's OCI resolve path having no end-to-end timeout (`pkg/pillar/cmd/downloader`), so a single stalled connection hangs the resolve indefinitely. This exact test has hit this root cause repeatedly per the ledger (first seen 2026-11-23, recurring through 2026-12-26, and again yesterday 2026-12-31 run #226 on this very test). Notably, `TestFlowLog` in *this* run passed (546s, slow but succeeded), so only this one resolve connection in this run was unlucky enough to get black-holed — consistent with the flake being connection-specific rather than a registry-wide outage.

## [2026-12-31 -- 0.0.0-16.0-stable-c114805c (run #226)](https://github.com/lf-edge/eve/actions/runs/52890451646)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/226/)

### TestAppsSuite: failure analysis

#### TestLayerDownloadErrorsBounded

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-31 04:03:15.920301167 +0000 UTC
```

##### Claude's conclusion

This is a well-documented recurring issue. Here's the summary:

**Root cause:** The device correctly processed config version 1 — live `evetest eve metrics` shows `last_processed_config` matching the target timestamp (`2026-12-31 04:03:15.920301167`) exactly — but the harness never saw it in time. The device's logs show both management ports (eth0/eth1) hit DNS/connectivity failures right after the two-port config was applied (`no DNS server available`, connection test only passing at 04:03:54), and then zedagent's `/metrics` POST (which carries `LastProcessedConfig`) hung on `eth1` for the full 120s client timeout, failing with `context deadline exceeded` at **04:05:18.777** — the exact instant the test's 2-minute confirm deadline expired. The metrics POST succeeded moments later (04:05:54 port retest, metrics confirmed recovering by ~04:05:51), just after the harness had already given up.

**Known/recurring:** Yes — this is a well-established recurring bug class per the ledger, not new. The identical signature (a stuck `/metrics` POST hanging the full 120s client timeout around a port/network reconfiguration, hiding an already-correct `LastProcessedConfig` from the controller until it clears right at or just past the 2-minute confirm deadline) has appeared repeatedly: `TestStaticIPv4Only` (2026-12-13, run #136), `TestSRIOVInterfaceOrder` (2026-12-16 run #151, recurring 2026-12-19), and `TestSwitchNIPortConfigRace` (2026-12-24). Tonight's occurrence on `TestLayerDownloadErrorsBounded` is a new test name hitting the same underlying zedagent/zedcloud metrics-path timing race during its initial two-port config apply, before the test even reached its layer-download logic.

I'm omitting the RELATED line since no PR diff was provided for this investigation.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000201225s (excluding download) waiting for app "c7111d3e-57aa-4f49-b19e-ae39d5c4b861" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is not overcommitted (17% CPU, 73% memory for VMs), ruling out broker contention as a trigger. The evidence is clear and consistent with the recurring pattern.

**Likely root cause:** `flowlog-test-app`'s container image resolve (`lfedge/evetest-ubuntu-ctr:1.0` against the test registry `192.168.170.2:5000`) started at `03:20:36.604` (`downloader: handleResolveCreate` → `lookupResolveStatus(...) not found`) and then produced zero further resolve log lines for the rest of the 5-minute run, leaving the app stuck in `RESOLVING_TAG`. Live inspection confirms the device still holds a TCP connection to `192.168.170.2:5000` in `ESTABLISHED` state with unacked data in its send queue (tx_queue=0x166, 10 retransmits), while a brand-new `curl` to the same registry/port from the same device succeeds instantly (200 OK, 6ms) — the registry is reachable but this one resolve connection is silently black-holed. The broker host is not overcommitted (17% CPU, 73% VM memory), ruling out host contention. This is the **same known, recurring issue** documented repeatedly in the ledger for this exact test (first seen 2026-11-23, recurring 2026-11-26, 2026-11-29, 2026-11-30, 2026-12-03, 2026-12-04) — a TCP black-hole against the test registry combined with pillar's OCI resolve path (`objectMetadata()`/`manifestsDescImg` in `pkg/pillar/cmd/downloader`) having no end-to-end timeout, so a single stalled connection hangs the resolve forever instead of failing/retrying within a bounded time. No PR diff was provided for this investigation, so no RELATED line is given.
#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.002024244s (excluding download) waiting for app "31b3a31b-5dde-4df6-964a-e4753f3092bb" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirms app `acl-app-1` (`31b3a31b-...`) is still stuck in `RESOLVING_TAG` right now, with the registry resolve TCP connection to `192.168.170.2:5000` sitting `ESTABLISHED` with unacked data (`tx_queue=0x166`, 10 retransmits) — identical fingerprint to this very run's earlier `TestFlowLog` failure — while a fresh `curl` to the same registry from the device succeeds instantly (200 in 5ms), proving the registry is healthy and only this connection is black-holed.

**Root cause:** This is the same TCP black-hole against the test registry (`192.168.170.2:5000`) combined with pillar's OCI resolve path having no end-to-end timeout, documented in the preceding `TestFlowLog` failure in this exact run (`live-investigation.md`) — it shares that root cause directly. Per `live-ledger.md`, this is also a known, long-recurring issue specifically for `TestLocalNetInstanceACLsWithFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`, first seen 2026-11-23 and recurring repeatedly since (2026-11-26, 2026-11-29, 2026-11-30, 2026-12-03, 2026-12-04, 2026-12-23, 2026-12-24, 2026-12-26, and others) with the same `RESOLVING_TAG`/black-holed-connection fingerprint each time. It is a pre-existing infrastructure/network flake, not a new product or test-logic bug.

## [2026-12-30 -- 0.0.0-16.0-stable-c114805c (run #221)](https://github.com/lf-edge/eve/actions/runs/52667297342)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/221/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7807  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"8WNZSUFU"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd7"}  storageList:{device:"nbd3"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd4"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd2"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd12"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/hostfs"  total:292}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd0"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd13"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/"  total:3904}  bootTime:{seconds:1798602191}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-16.0-stable-c114805c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"46918700-20cf-4f88-9eef-ec0bc58e033c"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-30T03:43:44.792890729Z"  lastRebootTime:{seconds:1798602224  nanos:792890729}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798602301  nanos:789658524}  lastSucceeded:{seconds:1798602733  nanos:485613467}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798602673  nanos:378137912}}  usage:PhyIoUsageMgmtOnly  networkUUID:"92d3479a-7eab-4b45-82f4-e128c3a88b35"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798602301  nanos:789658524}}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798602733  nanos:485539103}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"b15544db-a3e4-4852-8866-3981a3598d3e"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798602301  nanos:789658524}}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798602733  nanos:475326136}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1aae5beb-c96b-4d13-8484-4e1a03620315"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798602301  nanos:789658524}}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.6.25:53: skipped nameserver 10.35.6.25: DNS server is from a different network"  timestamp:{seconds:1798602733  nanos:474187530}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"4b259460-6b69-44fe-a89e-d41ed99f5dd5"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798602301  nanos:789658524}}}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798602294  nanos:916975844}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"ص\xbcOuVU\x1b׼\x11\x1bF\xa2O\xf0\xb7\xe2`\x9cb\xb2\x8fm\x17)Ki[\xab\xa5E"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1798602304  nanos:445788335}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_REPORT_TPM_EVENTLOG  optional_capabilities:{}  device_name:"edge-dev"
```

##### Claude's conclusion

Broker host is healthy (18% CPU, no swap, 68% memory committed), ruling out environment overcommit as a cause.

###### Root cause

Live inspection of `edge-dev` confirms the same bug previously logged for this exact test: `/etc/resolv.conf` has merged entries for eth0, eth1, and eth3, but eth2 only carries its static DNS server (`10.35.7.25`), missing the DHCP-leased one. `/run/dhcpcd/resolv.conf/eth2.dhcp` proves the DHCP lease succeeded and correctly obtained `nameserver 10.35.3.25` — the data was available, but NIM never merged it into the final resolv.conf. The `gotest.json` failure snapshot shows the identical signature (`eth2` DNS list containing only `10.35.7.25`), and `eth3`'s DNS-resolution error is expected/by-design (its `bad-dns3` endpoint has no upstream forwarders), so it's not part of the actual failure.

This is a **known, recurring issue** for `TestDeviceConnectivitySuite/TestDNSFunctionality`, first logged in the ledger on 2026-12-21 (run #176) and recurring again on 2026-12-25 (run #196) — same port (eth2), same missing DNS value, same mechanism (NIM failing to regenerate the merged resolv.conf when a port's DHCP lease completes after the network config with static DNS has already been applied). This run reproduces that same bug a third time. No PR diff was given for this investigation.
#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x2c8d06e343c0>: 
    failed to execute script over SSH for app 3f882257-ab93-46e5-97f4-8f70da72f9b6: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution
    )
    {
        msg: "failed to execute script over SSH for app 3f882257-ab93-46e5-97f4-8f70da72f9b6: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution\n)",
        err: <*ssh.ExitError | 0x2c8d06c0ad00>{
            Waitmsg: {status: 2, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

Host is healthy (10% CPU, no swap, 68% memory assigned to VMs across 7 sessions), ruling out environment overcommit.

**Root cause:** Live confirmation on the SDN right now (`tc qdisc show`, `evetest sdn net-model`) shows `qdisc netem ... loss 20%` still active on `eth0` — this is `TestIntermittentConnectivity`'s own Phase 2 impairment (`setTrafficControl(&api.TrafficControl{LossProbability: 20})`), captured mid-test exactly where the failure occurred: the scripted `ping -c 50 -w 75 http-server.test` inside the app (`evetest/tests/networking/failover_test.go:907`). The app's DNS resolution for `http-server.test` is served by the local NI's dnsmasq (`/run/zedrouter/dnsmasq.bn1.conf`), which forwards upstream to `10.16.16.25` over `eth0` — the same impaired link. `ping` issues a single, non-retried DNS query, so a single dropped UDP packet (query or reply) under 20% loss is fully sufficient to produce exactly the observed `ping: ... Temporary failure in name resolution` / exit status 2, with no need for an EVE/pillar defect.

This does share the same general origin as the earlier `TestDNSFunctionality` investigation in this run only in the trivial sense that both involve DNS — but the mechanisms are unrelated: that one was a genuine NIM per-port DNS-merge bug on a 4-port config's `eth2`, whereas this one is a single-`eth0` config where DNS resolution is proxied through the NI's own dnsmasq, an entirely different code path. Per the ledger, this exact test failed once before, on 2026-12-21, but with a different symptom (ping exit status 1, empty stderr — DNS resolution succeeded but zero ICMP replies arrived during the same 20%-loss phase, there attributed to a real but unconfirmed ICMP-specific NAT issue). Tonight's failure is the DNS-resolution step itself failing outright (exit status 2), which is a distinct, more mundane manifestation — so this is not a confirmed recurrence of the identical bug, but it is the second time this same single, non-retried diagnostic probe inside this phase's intentionally lossy link has failed, suggesting the test's probe itself is too fragile for the loss level it deliberately injects rather than pointing at a product defect.

## [2026-12-29 -- 0.0.0-16.0-stable-c114805c (run #216)](https://github.com/lf-edge/eve/actions/runs/52437441992)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/216/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 2.306s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"99a7799a-10b7-4c81-b722-b18a5309e827"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1798514481  nanos:350170730}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

Live state confirms table 801 (the NI's routing table) now holds the expected static/connected routes (0.0.0.0/0 unreachable fallback plus eth0/eth1/eth2 connected routes), consistent with the NI having converged after the test gave up.

**Root cause:** This is the same known, recurring transient NI route-convergence race documented in the ledger since **2026-11-21**, and recurring repeatedly since (2026-11-25, 2026-11-26, 2026-12-04, and again later in this same ledger). `gotest.json` shows `multi-port-ni` going `INIT -> ERROR` at 03:21:21.730 with the identical "internet"/"httpserver" static-route "not matching any port" errors, the test giving up after only 2.306s (03:21:21.738), and the NI self-resolving `ERROR -> ONLINE` at 03:21:28.576 — about 7 seconds later. Live `ip route show table all` now confirms the NI's table 801 holds all expected routes, proving the device-side convergence completed correctly shortly after the test aborted. As previously diagnosed, `TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go`) uses `.StopIf(niHasError)` on its initial NI-online wait without the tolerance for brief transient `ERROR` states that its sibling `TestLocalNI` deliberately has, making it susceptible to this exact race on multi-uplink devices. This is not a product bug — no PR diff was given for this investigation, so I'm omitting the RELATED line.

## [2026-12-28 -- 0.0.0-16.0-stable-c114805c (run #211)](https://github.com/lf-edge/eve/actions/runs/52213532294)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/211/)

### TestAppsSuite: failure analysis

#### TestVMAppPurgeAfterPowerCycle

##### Failure

```

Timed out after 951.618s.
The function passed to Eventually failed at /evetest/tests/apps/purge_helpers_test.go:131 with:
expected the purge counter file to exist
Expected
    <bool>: false
to be true
```

##### Claude's conclusion

SSH is fast and healthy right now (0.36s round-trip), confirming the device itself has recovered — the purge counter file genuinely exists on disk (`Number:1`, created 03:52:36), so this isn't a product bug in zedmanager.

Root cause: the test's `purgeCounter` check failed not because the file was missing on the device, but because the harness's file-transfer path (`ReadFile`→`scpFromEVE`, bounded by a 1-minute `fileTransferTimeout`) could not retrieve it — live confirmation is that the file was sitting on disk the whole time (`/persist/status/zedmanager/UuidToNum/a88ad9ef-...json`, `Number:1`, created 03:52:36, well before the "app-is-running-again" checkpoint at 03:55:51). The log evidence seals it: between that checkpoint and the final 951.618s timeout at 04:11:43, the test emitted **zero** log lines, consistent with every poll silently hitting a transport error on the single-file `ReadPublication` path (which, unlike `ReadAllPublications`, doesn't log a warning on failure) — and the fact that total elapsed time (951s) is over 3x the configured `purgeEndStateTimeout` (300s) fits a pattern of individual scp calls each stalling for their full 60s budget rather than failing fast, repeatedly, for 16 minutes straight. This is the same general class of issue as the 2026-12-07 (run #114) ledger entry for this exact test, where an SSH data connection silently black-holed while the controller-facing HTTPS traffic kept flowing fine — but that was a different manifestation (an interactive `ssh … cat` session hanging) and the ledger explicitly noted it had no prior entries, so this is not a confirmed recurrence of an identical signature, just the same recurring infrastructure pattern (an SDN/connection-tracking black hole affecting one TCP flow while the device stays otherwise healthy) showing up a second time against this test, now via the scp path instead of interactive ssh. SSH/scp access is fast and healthy right now, and the broker host is not overcommitted (14% CPU, 71% memory assigned, no swap), ruling out host contention as the cause.

## [2026-12-27 -- 0.0.0-16.0-stable-c114805c (run #206)](https://github.com/lf-edge/eve/actions/runs/52047689598)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/206/)

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000184824s (excluding download) waiting for app "cd294fe8-5fef-4eaf-bf8c-3a1ebc010344" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`acl-app-1` (`cd294fe8-5fef-4eaf-bf8c-3a1ebc010344`) is permanently stuck in `RESOLVING_TAG` on device `edge-dev` (confirmed live via `evetest eve app-info`). Live `/proc/net/tcp` shows two TCP connections from the device (pillar/volumemgr) to the test registry `192.168.170.2:5000` (hex `02AAA8C0:1388`) sitting `ESTABLISHED` (state `01`) with unacknowledged data stuck in the send queue (`tx_queue=0x66`) and 10 retransmits (`0x0A`) each — a classic TCP black-hole on the resolve connection. A brand-new `curl` to that same registry from the same device succeeds instantly (HTTP 200 in 6ms), proving the registry itself is healthy and only the pre-existing connection(s) are dead. The broker host is reasonably healthy (32% CPU, no swap used, 74% memory assigned to VMs across many concurrent suites), so this isn't a host-overcommit issue.

This is a **known, long-recurring issue for this exact test** — the identical signature (same registry, same `RESOLVING_TAG` state, ESTABLISHED-but-black-holed TCP connections with retransmits) is logged repeatedly in the ledger for `TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog`, first seen 2026-11-23 and recurring on at least 2026-11-26, 2026-11-29, 2026-11-30, 2026-12-03, 2026-12-04, 2026-12-23, 2026-12-24, and 2026-12-26 (the sibling test). It's attributed to a pre-existing infrastructure/network flake (likely SDN connection-tracking/NAT) combined with pillar's OCI tag-resolve path having no end-to-end timeout, not a new product or test-logic bug.

## [2026-12-26 -- 0.0.0-16.0-stable-c114805c (run #201)](https://github.com/lf-edge/eve/actions/runs/51887371057)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/201/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.000s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the exact same post-reboot log-pipeline stall logged before for this test. The device rebooted at 03:19:09 and came back `ONLINE` at 03:21:12 (boot time 03:20:23Z, confirmed by `uptime` on the live device). The downloader *did* correctly pick up the config and emit the expected message — I found `"transport.handlers:{downloader.transport.handlers 1 1 false 0..."` sitting right there in the device's local `newlogd` collect file (`/persist/newlog/collect/dev.log.keep.2586128416`) — but that file has been frozen at 368977 bytes since 03:21:09 (unchanged for 5+ minutes as of 03:26:32), and `/proc/net/unix` shows newlogd's `/run/devUpload_sink.sock` and `/run/devKeep_sink.sock` listening with **zero connected peers**, with `/persist/newlog/devUpload/` empty. So the log message was produced locally but never relayed through vector to the controller, which is what the test polls for, causing the 300s timeout.

This is a known, recurring issue for this exact test with the identical mechanism, previously logged in the ledger on 2026-12-06, 2026-12-08, 2026-12-12, 2026-12-14, 2026-12-19, and most recently 2026-12-23 (run #186) — same error text, same post-reboot `newlogd`→`vector` pipeline-connection stall. It does not share a root cause with any of the other failures logged earlier tonight (those were DNS-merge, DPC-fallback-timing, and OCI-resolve-blackhole issues on other suites/devices). The broker host is healthy (16% CPU, no swap, 77% memory committed to VMs), ruling out environment overcommit.

## [2026-12-25 -- 0.0.0-16.0-stable-c114805c (run #196)](https://github.com/lf-edge/eve/actions/runs/51713486660)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/196/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7807  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"318ONSVN"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/"  total:3904}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd3"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/hostfs"  total:292}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd5"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd7"}  storageList:{device:"nbd10"}  storageList:{device:"nbd11"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd13"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/status"}  bootTime:{seconds:1798168814}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-16.0-stable-c114805c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"59624f7c-30f0-432e-9e73-23d8bc9cfd91"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-25T03:20:49.06073698Z"  lastRebootTime:{seconds:1798168849  nanos:60736980}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798168939  nanos:549460740}  lastSucceeded:{seconds:1798169322  nanos:375023004}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1798169322  nanos:374830313}}  usage:PhyIoUsageMgmtOnly  networkUUID:"fd1eee18-ade0-49ce-87b1-249e332cabe2"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798168939  nanos:549460740}}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1798169262  nanos:207329593}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"30fe46e8-88da-4cfe-b17e-eed8137d7a48"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798168939  nanos:549460740}}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798169322  nanos:362247847}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"f3ba6691-8b54-4cfb-a952-d3945b5dc3a0"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798168939  nanos:549460740}}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.5.25:53: skipped nameserver 10.35.5.25: DNS server is from a different network"  timestamp:{seconds:1798169322  nanos:361856209}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"583a5076-155d-43c9-b207-17d44b727dbf"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1798168939  nanos:549460740}}}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798168920  nanos:765224448}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"V`T\xed8\xb2\xec\xb14\xbd]|\xb3\x1a\x9e\x8b\xa5+E\xea3\x81u\xf8\xf6\xbd\x14\r\x94\x13\xc0\xd3"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1798168923  nanos:503101486}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_REPORT_TPM_EVENTLOG  optional_capabilities:{}  device_name:"edge-dev"
```

##### Claude's conclusion

Host is healthy (16% CPU, no swap, 73% memory committed), ruling out environment overcommit.

I now have enough live evidence to write the root cause.

###### Root cause

This is a genuine, recurring EVE/pillar bug in NIM's per-port DNS-merge logic, reproducing the exact same signature already logged for this test on 2026-12-21 (run #176). Live evidence on `edge-dev` right now:

- `/etc/resolv.conf` and `DeviceNetworkStatus` both show eth2 with only its static DNS entry (`10.35.7.25`), never merging in its DHCP-leased server.
- dhcpcd's own per-interface file `/run/dhcpcd/resolv.conf/eth2.dhcp` proves the lease succeeded and DNS `10.35.3.25` was correctly obtained (`eth2: leased 172.30.2.146... ` at 03:22:25.429).
- `nim`'s `generateResolvConf` trace shows the mechanism: unlike eth0/eth1 (which already held cached DHCP leases from the pre-config "lastresort" bootstrap and could merge static+DHCP immediately when the real config applied at 03:22:21), eth2 had no pre-existing lease and only started soliciting DHCP *after* config apply (03:22:22.372, completing 03:22:25.429). The final `generateResolvConf` run at 03:22:41.669 — 16s after that lease completed — still shows eth2 with only 1 server, meaning NIM never re-triggered the resolv.conf merge after eth2's DHCP-lease-completion event, while eth0/eth1 (lease already cached) worked fine.

This is the same bug, same port (eth2), same missing DNS value (10.35.3.25), as the 2026-12-21 (run #176) `TestDNSFunctionality` failure — i.e. a **known, recurring issue since at least 2026-12-21**: NIM fails to regenerate the merged resolv.conf when a port's DHCP lease completes *after* the real network config (with static DNS) has already been applied, as opposed to a port whose DHCP lease was already cached beforehand. The `eth3` DNS-resolution-error condition is expected/by-design (its DNS endpoint `bad-dns3` has no upstream forwarders configured), so it is not part of the failure — the failure is purely the four-port DNS-merge check failing on eth2.

No PR diff was provided for this investigation.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device info through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *info.ZInfoDevice | len:0, cap:100>: 0x21fb974687e0
to receive something.
```

##### Claude's conclusion

Host is healthy (6% CPU, no swap, 68% memory assigned to VMs) — ruling out environment overcommit.

**Root cause:** This is a genuine timing bug in NIM's DPC-list fallback/recovery logic, exactly matching the race the test's own code comment already anticipates (and explicitly budgets 3 minutes for), but which here overran that budget. Live evidence from `gotest.json` and live NIM logs:

- Phase 4's migrated config (index 0: `eth0` no-IP/shared, `eth1` static w/ gateway `10.60.20.150`) was applied at 03:54:05, failed its controller-ping test at 03:54:23 (the MASQUERADE/forwarding on the gateway app wasn't fully effective yet), so NIM fell back to DPC index 1 — the still-cached pre-migration DHCP config.
- Because `eth0` is now `PhyIoUsageShared` and bridged into `ni-wan`, that fallback DPC still gets EVE a *direct* IP on the WAN segment (`10.60.10.104`), not routed through the app.
- Phase 5 then restricts the firewall at 03:54:31 to only allow the app's WAN IP (`10.60.10.150`), which immediately and permanently blocks that fallback DPC's direct `10.60.10.104` path — visible as repeated `ping ... context deadline exceeded` / `no DNS server available` failures at 03:55:17, 03:56:33, and 03:57:48.
- NIM's "kick started TestBetterInterval to try and get back to DPC at Index 0" logic (meant to retry the known-good migrated DPC) didn't actually retry index 0 until 03:57:48 — about 2m31s after first falling back, far longer than the test's lowered `timer.port.testinterval`/`testfailinterval` (60s each) — and that retry succeeded within 3s (`DPC_SUCCESS` at 03:57:51), i.e. the app-routed path had been working the whole time; NIM just took far too long to go back and check it.
- The test's own `infoTimeout` (3 minutes) gave up at 03:57:31, 20 seconds before that success.

This does not share a root cause with the already-investigated `TestDNSFunctionality` failure earlier in this run (that was an unrelated per-port DNS-merge bug on `eth2`). It is a different failure signature than the only prior `TestMgmtTrafficRoutedViaApp` ledger entry (2026-12-15, run #146), which was an IPv6-SLAAC-vs-IPv4-DHCP race at an earlier test phase — so this is not a previously-logged recurrence, though it's the same general class of bug (NIM's DPC-fallback/retry timing not matching this test's tuned intervals) that the test's own comments already show awareness of for Phase 4.

No PR diff was provided for this investigation.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000478034s (excluding download) waiting for app "c3cbd4e1-d2d9-41ef-871c-fa9596c1f4ab" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Last resolve attempt was at 03:32:07, and nothing since — confirming the resolve call is permanently stuck. I have enough evidence now.

###### Root cause

`acl-app-1` is permanently stuck in `RESOLVING_TAG` on device `edge-dev`. Live inspection shows two TCP connections from the device (zedbox) to the test registry `192.168.170.2:5000` still `ESTABLISHED` with unacknowledged data sitting in the send queue (`tx_queue=0x166`) and 10 retransmits each — a classic TCP black-hole — while a brand-new `curl` to that same registry from the same device succeeds instantly (HTTP 200 in ~11ms), proving the registry itself is healthy. Device logs confirm the last `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` resolve attempt was issued at 03:32:07 and never logged again — consistent with pillar's OCI tag-resolve path (`manifestsDescImg`/`remote.Get()`) having no end-to-end timeout, so the one stalled connection hangs the app's image resolution forever. The broker host is healthy (12% CPU, no swap, 72% memory committed to VMs), ruling out host overcommit.

This is a **known, long-recurring issue for this exact test** — the identical signature (same registry, same `RESOLVING_TAG` state, same ESTABLISHED-but-black-holed TCP connections) is logged repeatedly in the ledger for `TestLocalNetInstanceACLsWithFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`, first seen 2026-11-23 and recurring on at least 2026-11-26, 2026-11-29, 2026-11-30, 2026-12-03, 2026-12-04, 2026-12-23, and again last night 2026-12-24 (where it carried the exact same `tx_queue=0x166` fingerprint). It's a pre-existing infrastructure/network flake (likely SDN connection-tracking/NAT) combined with pillar's missing resolve-path timeout, not a new product or test-logic bug.

## [2026-12-24 -- 0.0.0-16.0-stable-e2ab0c19 (run #191)](https://github.com/lf-edge/eve/actions/runs/51496387546)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/191/)

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIPortConfigRace

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-24 03:42:44.601384183 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The device's own port reconfiguration succeeded correctly — live `ip -4 addr show` on `edge-dev` confirms `eth1` currently has no IPv4 address (as the config intends), and `/run/nim/DevicePortConfig` shows the version-1 DPC reached `DPC_SUCCESS` at 03:43:26, ~42s after being submitted. The test failure is not caused by EVE mis-applying the network config, but by **zedagent's zedcloud client retaining a stale cached source IP for `eth1`**: during the pre-onboarding "lastresort" DPC bootstrap (03:41:40–03:42:38), `eth1` briefly held a DHCP lease (`10.53.20.188`) from the SDN's bridge1 network while probing for an uplink. After the real config made `eth1` a no-IP L2-only port and the DPC succeeded, zedagent's deferred metrics-POST logic still tried to send via `eth1` using that long-gone `10.53.20.188` address at 03:44:28, hanging until it finally timed out at 03:44:48 ("`context deadline exceeded`"). In parallel, the `configTimerTask` responsible for polling/acknowledging the config (`getLatestConfig`) went completely silent after 03:42:53 and never logged another attempt before the test gave up at 03:44:46 — consistent with the same client machinery being stuck on the dead cached address and never getting back around to confirming `LastProcessedConfig` within the 2-minute window. The broker host is healthy (11% CPU, no swap, 69% memory committed), ruling out host overcommit.

This is a **known, recurring bug class**, not new: the ledger shows the identical mechanism — zedagent's metrics-report path binding to a stale/torn-down source IP across a port reconfiguration and hanging for the full client timeout, which hides the already-correct `LastProcessedConfig` from the controller until the stuck POST clears — first seen 2026-12-13 for `TestStaticIPv4Only` (run #136, DHCP→static transition) and recurring 2026-12-19 for `TestSRIOVInterfaceOrder` (SR-IOV role transition). Tonight it recurs again under a third trigger (the bootstrap-lease-on-`eth1` → no-IP transition in `TestSwitchNIPortConfigRace`), notably failing even before the test reached any of its intended Switch-NI race scenarios (Phases A–G), at the very first `ApplyConfig` call. No prior ledger entry exists for this specific test, but it's the same recurring zedagent/zedcloud staleness bug, not a new independent issue.
#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000945159s (excluding download) waiting for app "bcfcebfe-92fa-4f98-8b6a-252249d0b305" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (9% CPU, no swap, 69% memory committed to VMs) — ruling out environment overcommit as the cause.

**Root cause:** `app-1` (`bcfcebfe-92fa-4f98-8b6a-252249d0b305`) is stuck in `RESOLVING_TAG`. Live `/proc/net/tcp` on `edge-dev` shows a TCP connection to `192.168.170.2:5000` (hex `02AAA8C0:1388`) still `ESTABLISHED` with unacknowledged data stuck in the send queue (`tx_queue=0x228`) and 11 retransmits, while a fresh `curl` to that same registry from the same device succeeds instantly (200, 7.8ms) — i.e. the registry is reachable, but this specific connection is black-holed. Device logs confirm the prior resolve request for this datastore+image (`57a225b6-f011-4ab8-baf6-931a2e8adf6a+lfedge/evetest-ubuntu-ctr:1.2`) produced no further resolve-related log lines after 03:54:44, consistent with the stalled connection hanging forever since the OCI resolve path has no end-to-end timeout.

This is the **same known, long-recurring issue** for this exact test, first logged in the ledger on 2026-11-23 and recurring repeatedly since (2026-11-26, 2026-11-29, 2026-11-30, and others) — same registry, same `RESOLVING_TAG` symptom, same TCP-black-hole-with-retransmits fingerprint. It does not share a root cause with this run's earlier `TestSwitchNIPortConfigRace` failure (that one was a zedagent/zedcloud stale-source-IP metrics-POST hang, unrelated to registry connectivity). This is a pre-existing environment/network flake (likely SDN connection-tracking/NAT), not a new product or test-logic bug.

## [2026-12-23 -- 0.0.0-16.0-stable-e2ab0c19 (run #186)](https://github.com/lf-edge/eve/actions/runs/51233371477)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/186/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.000s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

###### Root cause

The device rebooted as part of the test (reboot issued 03:31:56, back ONLINE by 03:33:55, boot time 03:33:11), and the test then waited 300s (03:33:55–03:38:55) for a device log message confirming the downloader picked up `transport.handlers: 1 worker`. That message never arrived because, live right now, the post-reboot log pipeline is stuck: `newlogd`'s `dev.log.keep.*` collect file is frozen at 10481 bytes since 03:33:53.9 (5+ minutes with zero growth), and `/proc/net/unix` shows its `/run/devUpload_sink.sock` and `/run/devKeep_sink.sock` listening sockets with **zero connected peers** even though `vector` is running — i.e. nothing is draining newlogd into vector's upload path, so no device logs (including the one the test polls for) ever reach the controller.

This is identical to the signature in `live-ledger.md`: the same test, same error message (`"the downloader did not report a transport with 1 worker(s) after the reboot"`), previously logged on 2026-12-06, 2026-12-08, 2026-12-12, 2026-12-14, and 2026-12-19, always traced to this exact post-reboot `newlogd`→`vector` pipeline-connection stall. This is a **known, recurring issue going back at least to 2026-12-06**, recurring again tonight with the same mechanism, not a new or environment-specific problem (the broker host shows no signs of overcommit affecting this).

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000297998s (excluding download) waiting for app "92af69f3-ba7d-454d-a7a3-5dd6c8fc6cf8" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This confirms it: the last resolve-related progress for this app was at 03:29:02 (`updating file location to .../downloader/pending/...`), and nothing since — the OCI tag-resolve TCP connection stalled right after and has produced zero further log lines, consistent with the stuck `ESTABLISHED` connections found in `/proc/net/tcp` now.

**Root cause:** `acl-app-1` is stuck in `RESOLVING_TAG` because its OCI registry resolve connection to `192.168.170.2:5000` silently black-holed. Live `/proc/net/tcp` on `edge-dev` shows two `ESTABLISHED` connections to the registry with unacknowledged data sitting in `tx_queue` (0x228 bytes) and 11 retransmits each, while a brand-new `curl` to the same registry from the same device succeeds instantly (HTTP 200 in 5ms) — proving the registry itself is healthy and reachable, only the pre-existing connection is dead. Device logs show no resolve progress for this app since 03:29:02, consistent with the pillar OCI resolve path having no end-to-end timeout and hanging forever on a stalled connection. The broker host is healthy (14% CPU, no swap, 72% memory committed), ruling out environment overcommit.

This is a **known, long-recurring issue** — the exact same signature (ESTABLISHED-but-black-holed connection to this same test registry, tag-resolve hang, no end-to-end timeout in the resolve path) is logged repeatedly in the ledger for this same test (`TestSwitchNetInstanceACLsWithFlowLog`/`TestSwitchNetworkInstanceSuite`), first seen 2026-11-23, recurring 2026-11-26, 2026-11-29, 2026-11-30, and 2026-12-04. It's an infrastructure/network flake against the test registry, not a product or test-logic bug, and does not appear tied to this run's commit (e2ab0c19, vTPM PCR-bank-probe changes — unrelated code path).

## [2026-12-22 -- 0.0.0-16.0-stable-e2ab0c19 (run #181)](https://github.com/lf-edge/eve/actions/runs/50959036608)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/181/)

### TestSecuritySuite: failure analysis

#### TestVCom

##### Failure

```

vComLink check script failed: 
Unexpected error:
    <*fmt.wrapError | 0x2774a922d840>: 
    unable to reach app "9e9db7d8-73b0-4daa-a109-2ada2d20c9b2" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"9e9db7d8-73b0-4daa-a109-2ada2d20c9b2\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x2774a9fdd7e0>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live evidence from `gotest.json` pins down a precise sequence: the VM (`vcom-test-vm`, booted 03:21:05, reached `RUNNING` at 03:21:11) went through ~40s of `i/o timeout` / `no route to host` on `172.20.20.123:2222` — normal early-boot flakiness while the guest's network/DNAT path settles — then briefly succeeded once at 03:21:52.644 (passing the `vm-ssh-ready` checkpoint). But the very next connection attempts, made only ~50ms later for the actual vComLink check, all got an instant TCP `connection refused` (not a timeout), and all three retries failed identically within 7ms of each other — consistent with the guest's SSH service accepting one connection and then dying/restarting right after, rather than a network-path problem. Checking the live system now confirms the path itself is healthy again: `evetest sdn ssh` can open `172.20.20.123:2222` externally just as the harness does, the device's DNAT rule for `9e9db7d8…` → `10.50.0.2:22` is correctly in place, and the guest has a valid ARP/DHCP lease — so whatever broke was transient and guest-side, not a persistent EVE/pillar network defect. The app's own console log stops right at the Alpine Linux boot banner with no further output (no sshd/network log lines), which is inconclusive on its own but doesn't contradict a guest-side SSH service flap.

This is a different symptom/test than the only prior `TestSecuritySuite`-related entries in the ledger: the 2026-12-21 `TestVComContainer` failure (new test, privilege-drop `exit code 120` inside a container) and several `TestSecuritySuite`-level broker-dial-timeout entries (pre-provisioning gRPC `i/o timeout` to `10.208.13.88:50221`, never reaching a device at all). Neither matches this signature — `TestVCom` itself has no prior ledger entry, so this is a new, not-previously-logged failure, though it resembles the general "SSH/guest-boot network stall" theme seen in other suites (e.g. `TestLocalNIUplinkFlap`) rather than being the same bug.

No PR diff was provided for this investigation.

## [2026-12-21 -- 0.0.0-16.0-stable-e2ab0c19 (run #176)](https://github.com/lf-edge/eve/actions/runs/50718036212)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/176/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7807 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"DAF0LFI0" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtOnly} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByBaseOS:true ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"} usage:PhyIoUsageMgmtOnly} dns:{DNSservers:"10.35.4.25:53" DNSservers:"10.35.5.25:53" DNSservers:"10.35.6.25:53"} storageList:{device:"nbd2"} storageList:{mountPath:"/hostfs" total:292} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd4"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/" total:3904} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/config" total:1} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd0"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd9"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd3"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd12"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd13"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/newlog"} bootTime:{seconds:1797823301} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-16.0-stable-e2ab0c19-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"8ac045df-165e-42f9-ae1f-5ee098ce743b" lastRebootReason:"NORMAL: First boot of device - at 2026-12-21T03:22:28.23246168Z" lastRebootTime:{seconds:1797823348 nanos:232461680} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1797823426 nanos:974579112} lastSucceeded:{seconds:1797823811 nanos:312937593} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true dhcpType:4 subnet:"172.30.0.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} up:true location:{UnderlayIP:"80.81.249.9" City:"Berlin" Country:"DE" Loc:"52.5244,13.4105" Org:"AS15657 Speedbone Internet & Connectivity GmbH" Postal:"10119"} err:{timestamp:{seconds:1797823811 nanos:312713397}} usage:PhyIoUsageMgmtOnly networkUUID:"03137d9e-c5d6-4e11-9bf1-6d7a35e9c3e9" cost:2 mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1797823426 nanos:974579112}}} ports:{ifname:"eth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"172.30.1.0/24" domainname:"test." proxy:{} macAddr:"1e:68:56:62:e1:30" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} up:true location:{UnderlayIP:"80.81.249.9" City:"Berlin" Country:"DE" Loc:"52.5244,13.4105" Org:"AS15657 Speedbone Internet & Connectivity GmbH" Postal:"10119"} err:{timestamp:{seconds:1797823751 nanos:80559617}} usage:PhyIoUsageMgmtAndApps networkUUID:"c74a32da-30f8-48e4-a42d-a22eb7ca226f" cost:2 mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1797823426 nanos:974579112}}} ports:{ifname:"eth2" name:"ethernet2" isMgmt:true dhcpType:4 subnet:"172.30.2.0/24" proxy:{} macAddr:"ce:30:0f:9c:43:d9" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25"} up:true location:{UnderlayIP:"80.81.249.9" City:"Berlin" Country:"DE" Loc:"52.5244,13.4105" Org:"AS15657 Speedbone Internet & Connectivity GmbH" Postal:"10119"} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1797823811 nanos:299545400} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"ac953e9f-6dc8-4926-acb2-68422bc9e28b" cost:1 mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1797823426 nanos:974579112}}} ports:{ifname:"eth3" name:"ethernet3" isMgmt:true free:true dhcpType:4 subnet:"172.30.3.0/24" domainname:"test." proxy:{} macAddr:"d6:42:ef:26:d8:c8" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} up:true location:{UnderlayIP:"80.81.249.9" City:"Berlin" Country:"DE" Loc:"52.5244,13.4105" Org:"AS15657 Speedbone Internet & Connectivity GmbH" Postal:"10119"} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.6.25:53: skipped nameserver 10.35.6.25: DNS server is from a different network" timestamp:{seconds:1797823811 nanos:299155466} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtOnly networkUUID:"65e5a4aa-3fee-43ec-b0df-233c46cce3f1" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1797823426 nanos:974579112}}}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1797823407 nanos:565910756} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x1a \xc0L\x9e\xcfR\x1b\xcbT\x87\xdd\x06\x14\xff\x05\x07\x85\xed\x8ch\xf8\xa9\x0b\xd9W\xb6R\xfc\xaa\xe3\xd6"} configItemStatus:{configItems:{key:"agent.nim.debug.loglevel" value:{value:"debug"}} configItems:{key:"agent.nim.debug.remote.loglevel" value:{value:"debug"}} configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testduration" value:{value:"10"}} configItems:{key:"timer.port.testinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1797823417 nanos:345605860} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_REPORT_TPM_EVENTLOG optional_capabilities:{} device_name:"edge-dev"
```

##### Claude's conclusion

Host is healthy (18% CPU, no swap, 75% RAM assigned — within normal range), ruling out environment overcommit as the cause.

###### Root cause

This is a genuine EVE/pillar bug in NIM's per-port DNS-server reconciliation, not a test or environment issue. Live evidence: the SDN's dnsmasq log confirms it correctly ACKed eth2's DHCP lease with `option:6 dns-server 10.35.3.25` at 03:23:53, and device logs confirm dhcpcd on eth2 leased the address at 03:23:54. But NIM's `generateResolvConf` trace shows eth0 and eth1 correctly merged their static-pushed DNS servers with their freshly re-leased DHCP DNS servers by 03:24:10 (`eth0: [10.35.5.25 10.35.0.25]`, `eth1: [10.35.6.25 10.35.1.25 10.35.2.25]`), while eth2 got stuck at only its static entry (`eth2: [10.35.7.25]`) and never picked up the leased `10.35.3.25` — confirmed still missing in the live `DeviceNetworkStatus` (`eth2 DNS=["10.35.7.25"]`) and `/etc/resolv.conf` right now, over 9 minutes after the lease completed. Since the test's wait condition requires all four ports to have their expected (static+DHCP) DNS servers, it can never succeed with eth2 permanently short one entry.

This does **not** share a root cause with the only prior `TestDNSFunctionality` ledger entry (2026-12-16, run #151), which was a total network blackout across all four interfaces during NI-config reconciliation — a different failure mode. Tonight's failure is a new signature: a per-interface DNS-merge race/bug specific to the DHCP-client-recreate path for one port (eth2), not previously logged. No other test in this run's suite failed, so there's no shared cause there either, and the broker host is healthy, ruling out environment causes.
#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x36cb9471f6e0>: 
    failed to execute script over SSH for app fb774a2f-1a1a-4bc9-87bd-01d69af23911: Process exited with status 1 (stderr: )
    {
        msg: "failed to execute script over SSH for app fb774a2f-1a1a-4bc9-87bd-01d69af23911: Process exited with status 1 (stderr: )",
        err: <*ssh.ExitError | 0x36cb9441e680>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

**Root cause:** `TestIntermittentConnectivity` failed when `device.RunShellScriptInsideApp` ran `ping -c 50 -w 75 http-server.test` inside the app under the test's intentional 20% packet-loss impairment on eth0, and that ping returned exit status 1 with empty stderr — i.e. it got **zero** successful replies over the full 75s window (DNS resolution clearly succeeded, since iputils-ping would have printed a resolution error to stderr otherwise). That is statistically incompatible with just 20% random loss (expected ~18+ successful round-trips out of 50): live, right now, a plain ping from the device host itself to the same `http-server.test` over the same physical lossy link (confirmed still active via SDN's `tc qdisc show`, `netem ... loss 20%` on eth0) gets through fine at ~35% loss, not a total blackout. In the same window, the test's own TCP-based checks (SSH connect, periodic `ZInfoDevice` delivery for both `waitForFreshInfo` calls) all succeeded under the identical impairment, and device logs show no NI reconfiguration, ACL/iptables churn, or route flap during 03:48:02–03:50:22 — ruling out a config-apply race. The broker host is healthy (7% CPU, no swap, 69% memory committed) at 96 CPUs, ruling out host overcommit/VM starvation. This points to a real, localized outage specific to ICMP egress from the app's NAT path (not the general lossy-link behavior the test intends to exercise), but since the condition had already cleared by the time I could inspect it live, I could not pin down the exact pillar/NAT mechanism responsible.

This does **not** share a root cause with the earlier `TestDNSFunctionality` failure already investigated in this run (a per-port DNS-merge bug on `eth2` in a 4-port config) — this test uses a single-`eth0` DHCP config with a local NI, an unrelated code path. Per the ledger, the only prior `TestIntermittentConnectivity` entries (2026-11-23) were a cascading "orphaned SDN VM already exists" setup-phase infrastructure failure — a completely different symptom (that one never got past setup; this one failed deep into Phase 2 after the app had been running stably for ~70s and had already passed a Phase-1 curl check). So this is a new, not-previously-logged failure signature for this test, not a known recurring issue.

No PR diff was provided for this investigation.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNIUplinkFlap

##### Failure

```

Timed out after 300.001s.
The function passed to Eventually failed at /evetest/tests/networking/uplink_flap_test.go:352 with:
Unexpected error:
    <*fmt.wrapError | 0x9fc50f27560>: 
    unable to reach app "2e12d9cd-535d-4aa5-8009-b35e84dc6920" SSH on device "edge-dev": no reachable endpoint among [172.20.21.42:2222]
    {
        msg: "unable to reach app \"2e12d9cd-535d-4aa5-8009-b35e84dc6920\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.21.42:2222]",
        err: <*errors.errorString | 0x9fc51653490>{
            s: "no reachable endpoint among [172.20.21.42:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

This is a repeat of the exact same failure signature logged once before in this suite, on 2026-11-29 (run #74): the `uplink-flap-app` guest never brings up networking during Phase 1 (baseline), before any uplink flap is ever exercised, so the SSH port-forward to `172.20.21.42:2222` has no live endpoint. Live evidence confirms this is again a guest-boot/networking stall, not an EVE product bug:

- The app reached `RUNNING` cleanly at 03:56:19, and EVE's own `ZInfoApp` for it shows only `macAddr`/`defaultRouters`/`devName` — no `IPAddrs` ever got published.
- `ip -s link show nbu1x1` shows only **12 RX packets / 936 bytes** since boot — the exact same number of packets as the 2026-11-29 occurrence — meaning the guest essentially never transmitted on its interface.
- `/run/zedrouter/dnsmasq.leases/bn1` is empty (zero bytes): no DHCPDISCOVER/ACK was ever negotiated.
- `ip neigh show dev bn1` shows the reserved guest address `10.1.0.100` stuck in `FAILED` state (ARP never answered by the guest), with only a stale IPv6 link-local neighbor entry present — consistent with the guest's `eth0` never being configured by its own ifupdown/dhcpcd.

Unlike the 2026-11-29 occurrence, the broker host right now is healthy (6% CPU, no swap, 67% RAM assigned to VMs, not overcommitted), so host contention is not a plausible contributing factor this time — this looks like a genuine intermittent guest-boot/cloud-init networking stall in the pinned Alpine image (or a gap in the test's assumption that it always auto-configures `eth0` without an explicit cloud-init network-config), rather than an environment-load artifact. This is a **known, recurring issue for `TestLocalNIUplinkFlap`, first seen 2026-11-29**, now recurring 2026-12-21 (22 days later) with an essentially identical signature. No other test failed earlier in this run to share a cause with.

## [2026-12-19 -- 0.0.0-16.0-stable-e2ab0c19 (run #166)](https://github.com/lf-edge/eve/actions/runs/50434914697)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/166/)

### TestAppNICsSuite: failure analysis

#### TestSRIOVInterfaceOrder

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-19 03:16:55.619563164 +0000 UTC
```

##### Claude's conclusion

###### Root cause

This is a timing race, not a product bug — confirmed live. The test submitted config version 1 at 03:16:55.619563164, which reassigned `eth0` from the mgmt "lastresort" DPC into the SR-IOV test's dedicated network (`ethernet0`/NetworkUUID `ff5a0b82…`). During that port-role transition both `eth0` and `eth1` briefly lost DNS resolution (`"no DNS server available"`, 03:17:10–03:17:17), and the new DPC didn't pass its network test and reach `DPC_SUCCESS` until 03:17:42 — well inside the 2‑minute confirm window.

The actual culprit is a metrics report: zedagent started a `/metrics` POST at 03:17:06, right as the transition began. The `eth1` attempt failed immediately (`bind: cannot assign requested address`, its IP was being torn down), but the `eth0` attempt hung in DNS resolution for the full 120s client timeout, only giving up with `context deadline exceeded` at **03:19:06.742** — about 10 seconds after the harness's confirm deadline (~03:18:55) and 10 seconds after the harness already declared failure at 03:18:56. Checking the device live right now, its current metrics already show `last_processed_config: 2026-12-19 03:16:55.619563164` (exactly the target), confirming EVE did process the config correctly — the harness just didn't see it in time because the carrying metrics POST was stuck. The broker host is healthy (19% CPU, no swap, 75% memory committed to VMs), ruling out host overcommit.

This is the **same known, recurring signature** logged for this exact test on 2026-12-16 (run #151): a stuck `/metrics` POST racing the 2-minute `LastProcessedConfig` confirm window during an uplink's role transition (there it was `eth1` becoming the SR-IOV PF; tonight it's `eth0`'s network reassignment). No other failure occurred earlier in tonight's run to share a cause with (`TestNetworkAdapterPassthrough` in this same suite ran separately). No PR diff was provided for this investigation, so I'm omitting the RELATED line.

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.002s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

Root cause: the device rebooted at ~03:23:50 (current uptime is 6 min as of 03:29:50), and `newlogd` wrote its first post-reboot collect file (`dev.log.keep.512046000`) at 03:24:13 — but that file has not grown since (still 368530 bytes, mtime frozen at 03:24:13:199, now 5+ minutes later). Live inspection of `/proc/net/unix` shows `newlogd`'s listening sockets `/run/devUpload_sink.sock` and `/run/devKeep_sink.sock` have zero connected peers, and `vector`'s own fd list holds no socket matching those inodes — i.e. nothing is draining newlogd into vector's upload pipeline, so no device logs (including the downloader's "transport handlers: 1" message the test waits for) ever reach the controller, which is exactly why the harness observed `len:0` log messages for the full 300s.

This is the same root cause as the ledger's 2026-12-14 entry for this identical test/failure message (`baseosmgr`... no, same test `TestDownloadBurstWithDeadMgmtPorts`, same "downloader did not report a transport with 1 worker(s) after the reboot" message), which was itself a recurrence first seen 2026-12-06, then 2026-12-08, 2026-12-12, and 2026-12-14. This is a **known, recurring issue going back at least to 2026-12-06** — a post-reboot `newlogd`→`vector` log-pipeline connection stall that silently drops all device logs from reaching the controller, now recurring again tonight (2026-12-19). The broker host is healthy (24% CPU, no swap, 73% memory committed), ruling out environment overcommit as a cause.

## [2026-12-18 -- 0.0.0-16.0-stable-5dc70a93 (run #161)](https://github.com/lf-edge/eve/actions/runs/50213699625)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/161/)

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-5dc70a93-kvm-amd64
```

##### Claude's conclusion

Confirmed: IMGB is still `partitionState:"unused", status:INITIAL` — the new image never got activated or mounted. This matches the exact recurring signature from every prior night.

Likely root cause: `baseosmgr` on device "edge-dev" hung permanently mid-install, identical to the preceding six nights. Live logs show it reached `WriteToPartition IMGB, /dev/vda3` and logged `Waiting for image to be mounted` at 03:51:01.254, producing zero further `baseosmgr` log lines in the ~19 minutes since (now 04:10:02), while `zedagent` continues logging normally (metrics/network updates at 04:09:59–04:10:00) — confirming a localized stall rather than a general device freeze. Live device info confirms `IMGB` is still stuck at `partitionState:"unused", status:INITIAL`, so the new partition was never activated and the device never rebooted. The broker host is healthy (11% CPU, no swap, 73% memory committed to VMs), ruling out host overcommit.

This is a **known, recurring issue** dating back at least to 2026-12-12, with this exact test failing from this exact `baseosmgr` install/activate hang at "Waiting for image to be mounted" on 2026-12-12 through 2026-12-17 without a break — tonight (2026-12-18) is at least the **seventh consecutive night** of the same underlying EVE bug, now on a new commit (5dc70a93 vs. the prior six nights' 659fa781), confirming it persists across commits rather than being tied to one change. No PR diff was provided for this investigation.

## [2026-12-17 -- 0.0.0-16.0-stable-659fa781 (run #156)](https://github.com/lf-edge/eve/actions/runs/49963892832)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/156/)

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

Broker host is healthy (12% CPU, no swap, 70% memory committed to VMs — not overcommitted), ruling out host-side environment causes.

**Root cause:** `baseosmgr` on device "edge-dev" hung permanently mid-install — identical to the last five nights. Live logs show the base-os content tree reached 100%/`LOADED` and `doBaseOsActivate` → `installWorker` began `WriteToPartition IMGB, /dev/vda3`, logging `Waiting for image to be mounted` at 03:38:44.442, with **zero further `baseosmgr` log lines** in the ~19 minutes since (now 03:57:58), while `zedmanager`/`zedagent` continue logging normally — confirming a localized stall, not a general device freeze. Live device info confirms `IMGB` is still stuck at `partitionState:"unused", status:INITIAL` with the new image sitting at `downloadProgress:100, status:LOADING`, so the device never activated the new partition and never rebooted.

This is a **known, recurring issue** dating back at least to 2026-12-12 — the ledger shows this exact test failing with this exact `baseosmgr` install/activate hang at or near "Waiting for image to be mounted" on 2026-12-12, 12-13, 12-14, 12-15, and 12-16, all on commit `659fa781`. Tonight's failure (2026-12-17) is at least the **sixth consecutive night** of this same underlying EVE bug, not a new or environment-caused failure. No PR diff was provided for this investigation, so I'm omitting the RELATED line.

## [2026-12-16 -- 0.0.0-16.0-stable-659fa781 (run #151)](https://github.com/lf-edge/eve/actions/runs/49706225752)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/151/)

### TestAppNICsSuite: failure analysis

#### TestSRIOVInterfaceOrder

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-16 03:13:06.604081529 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The device correctly processed the new config at 03:13:07–08 (zedagent's `parseConfig` walked through all parsers and `last_processed_config` on the live device now shows exactly `1797390786.604081529`, matching the target the test wanted), but the harness never saw it in time. The culprit is the *metrics* report that carries `LastProcessedConfig`: at 03:13:08 zedagent's first post-onboarding metrics publish tried to send via `eth1` (the interface the test's SR-IOV config is about to dedicate as the PF) and hung there for the full 120s client timeout — `"client.Do (timeout 120000000000) fail: ... context deadline exceeded"` / `"All attempts to connect to .../metrics failed: send via eth1"` — before falling back to `eth0` and finally succeeding at **03:15:08.46**, i.e. **1 second after** the test's fixed 2-minute confirm deadline (03:15:07). The broker host itself is healthy (20% CPU, no swap, 74% memory committed), so this isn't host overcommit — it's a genuine timing race inside EVE's metrics-send path.

This is the same failure *signature* (`"failed to confirm the latest config ... LastProcessedConfig"` caused by a stuck `/metrics` POST racing the 2-minute confirm window) previously seen in `live-ledger.md` for `TestStaticIPv4Only` on 2026-12-13 (run #136), where a DHCP→static IP transition caused the metrics client to hang on a stale source IP for 120s and miss the window by seconds. Here the trigger is different (eth1 transitioning into an SR-IOV PF/dedicated role rather than a DHCP→static switch), so it's not literally the same recorded entry for `TestSRIOVInterfaceOrder`, but it is a recurrence of the same underlying class of bug in zedagent's metrics-report path around network-port reconfiguration timing. No other failures in this run's suite share this root cause (`TestNetworkAdapterPassthrough` passed cleanly).

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.001085271s (excluding download) waiting for app "24929cab-c8f6-4512-89d6-88e264f671c7" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

TestFlowLog hit the same RESOLVING_TAG state transiently at 03:48 but recovered and passed (560s — so it stalled but eventually succeeded before its own timeout). The current failure is a harder/longer version of the same stall. I have enough evidence.

**Root cause:** `acl-app-1`/`acl-app-2` are permanently stuck in `RESOLVING_TAG` on device "edge-dev" — `countRunningAppsForUUIDs` confirms this every 5s from 04:03:12 through the 5-minute timeout at 04:08:12, with zero further resolve-related log lines after the `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` call issued at 04:01:11.669/.678. Live `/proc/net/tcp` on the device right now shows two TCP connections to `192.168.170.2:5000` (hex `02AAA8C0:1388`) still `ESTABLISHED` with unacknowledged data stuck in the send queue (`tx_queue=0x166`) and 11 retransmits, while a fresh `curl` to that same registry from the same device succeeds instantly (200, 6.6ms) — i.e. the registry is reachable, but these two specific connections are black-holed. The broker host (`pve-kratos`) is healthy (21% CPU, no swap, 703 GiB free RAM), ruling out host overcommit.

This is the **same known, recurring issue** documented repeatedly in the ledger for this exact test — first seen 2026-11-23, recurring on 2026-11-26, 2026-11-29, 2026-11-30, 2026-12-03, and 2026-12-04 — a TCP connection-tracking/NAT black hole against the test registry combined with pillar's OCI resolve path (`manifestsDescImg`/`remote.Get()`) having no end-to-end timeout, so a single stalled connection hangs the app in `RESOLVING_TAG` forever. It also shares a root cause with this very run's earlier `TestFlowLog`, which hit the identical `RESOLVING_TAG` stall at 03:48:33 but happened to recover (passing at 560s, just under its own timeout) — this run's `TestLocalNetInstanceACLsWithFlowLog` simply didn't get as lucky before the 5-minute deadline. Not a new product or test-logic bug.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

Confirmed: it's now 03:43:10 UTC — 19 minutes after `baseosmgr`'s last log line ("Waiting for image to be mounted" at 03:24:24.184) — and no further `baseosmgr` lines have appeared since, while `zedagent`/`zedrouter`/`zedmanager` are still logging normally seconds ago. IMGB stays `partitionState:"unused", status:INITIAL` in live device info, confirming the install never progressed past that point and the device never rebooted.

**Root cause:** `baseosmgr` on device "edge-dev" hung permanently mid-install, stalling right after `WriteToPartition IMGB, /dev/vda3` logged "Waiting for image to be mounted" at 03:24:24 — identical to the prior nights' signature — while other pillar services continue operating normally, confirming a localized goroutine/pubsub stall rather than a general device freeze or host issue.

This is the same root cause as the top-of-ledger entry for last night's run (2026-12-15), and is a **known, recurring issue** going back at least to 2026-12-12 — now at least 5 consecutive nights of `TestEVEUpgradeKVMtoKVMWithOCIDatastore` failing with this exact `baseosmgr` install/activate hang at or near "Waiting for image to be mounted" after `WriteToPartition`, all on commit `659fa781`. No other test failed earlier in tonight's run to share a cause with, and no PR diff was given for this investigation.

## [2026-12-15 -- 0.0.0-16.0-stable-659fa781 (run #146)](https://github.com/lf-edge/eve/actions/runs/49451389469)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/146/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 1.900s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"0bccec19-58e4-4725-8ed2-568f95a1d2d7"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1797304384  nanos:909889444}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

Live table 801 (the NI's routing table) now shows all expected routes converged: default via eth0 (172.22.10.1), default via eth2 (192.168.30.1), plus the eth0/eth1/eth2 connected routes — confirming the NI resolved itself shortly after the test gave up, exactly as in the ledger's prior occurrences.

**Root cause:** This is the same known, recurring transient NI route-convergence race seen repeatedly in the ledger. `gotest.json` shows `multi-port-ni` transitioned `INIT → ERROR` at 03:13:05 with the identical "internet"/"httpserver" static-route "not matching any port" errors, then self-resolved `ERROR → ONLINE` just 7 seconds later at 03:13:12 — well after the test's harness gave up waiting at only 1.900s (`routing_test.go:665`). Live inspection just now confirms table 801 is fully converged (default routes via eth0 and eth2, plus all connected routes), matching the "resolves moments after timeout" pattern.

This is a **known, recurring issue**, first logged 2026-11-21 and recurring on 2026-11-25, 2026-11-26, and 2026-12-04 — all in this same ledger, all attributed to `TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go`) using `.StopIf(niHasError)` on its initial NI-online wait without the tolerance for brief transient `ERROR` states that its sibling `TestLocalNI` deliberately has. The product/device-side convergence itself is working correctly within seconds; the test is simply too impatient. No other failure occurred earlier in this run to share a root cause with. No PR diff was provided for this investigation, so I'm omitting the RELATED line.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Expected
    <[]string | len:1, cap:1>: [
        "fe80::16:3eff:fe02:1",
    ]
to contain element matching
    <string>: 10.60.20.150
```

##### Claude's conclusion

Host is healthy (19% CPU, 72% RAM assigned, no swap pressure) — not an environment overcommit issue. This is a pure test-timing race, fully confirmed by live data.

**Root cause:** Live `evetest eve app-info mgmt-gw-app -t=5` shows the exact sequence: vif1 (ni-lan) first reports only its IPv6 link-local address (`fe80::16:3eff:fe02:1`, from SLAAC) — this satisfied the test's `Eventually` predicate at `routing_test.go:1627-1640`, which only checks `len(vif.IPAddrs) != 0` per VIF rather than waiting for the specific expected IP. The very next published `ZInfoApp` update, moments later, adds the real DHCP-assigned IPv4 `10.60.20.150` to that same VIF — but by then the test had already captured `appInfo` from the premature IPv6-only snapshot and failed the subsequent strict `ContainElement(lanAppIP)` check at line 1644. This is a race in the test itself (IPv6 SLAAC beating IPv4 DHCP to be the "first non-empty IPAddrs" update), not an EVE functional bug — the device correctly assigned both IPs within ~1 polling cycle.

This is a new failure signature, not previously seen: the ledger's only prior `TestMgmtTrafficRoutedViaApp` entry (2026-11-23, run #43) was an unrelated cascading orphaned-Proxmox-VM provisioning failure, not this IP-race. It doesn't share a cause with anything else in tonight's run either (no other suite/test entries yet). No PR diff was provided for this investigation.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

TestEVEUpgradeKVMtoKVM passed, so this failure doesn't share a cause with another failure earlier in this run.

**Root cause:** `baseosmgr` on device "edge-dev" hung permanently mid-install. Logs show the base-os content tree downloaded and verified successfully (reached 100%/`LOADED` by 03:24:27), then `doBaseOsActivate` → `installWorker` began `WriteToPartition IMGB, /dev/vda3`, logged `Waiting for image to be mounted` at 03:24:27.312, and produced **zero further `baseosmgr` log lines** for the remaining ~19 minutes of the run (through 03:43:49). `IMGB` stayed stuck at `partitionState:"unused", status:INITIAL` the whole time. Meanwhile `zedagent`/`zedrouter`/`volumemgr` kept logging normally (e.g. periodic disk-metric updates), confirming this is a localized goroutine/pubsub stall in `baseosmgr`, not a general device freeze, disk failure, or broker overload — so the device never finished activating the new partition and never rebooted, causing the test's upgrade-wait to time out.

This is a **known, recurring issue**: the ledger shows the identical `TestEVEUpgradeKVMtoKVMWithOCIDatastore` test has failed with this exact `baseosmgr` install/activate hang (stalling right at or near "Waiting for image to be mounted" after `WriteToPartition`) on at least three prior nights — 2026-12-12, 2026-12-13, and 2026-12-14 — all under the same commit `659fa781`. Tonight's failure matches that signature precisely (same stall point, same version), making this at least the fourth consecutive night of the same underlying EVE bug rather than a new or environment-caused failure.

## [2026-12-14 -- 0.0.0-16.0-stable-659fa781 (run #141)](https://github.com/lf-edge/eve/actions/runs/49202221232)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/141/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.000s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

Host is healthy (2% CPU, no swap pressure, only 3/10 sessions) — this isn't an environment/overcommit issue.

**Likely root cause:** Confirmed live — this is the same device-side `newlogd`→`vector` log-pipeline stall seen in prior nightly runs. The device rebooted around 03:15:3x; its current collect file `/persist/newlog/collect/dev.log.keep.3364054629` stopped growing at 03:15:59 (69 lines, 45238 bytes — well short of the normal ~550KB rotation size) and still hadn't advanced 6+ minutes later. Checking `/proc/net/unix` and both processes' open file descriptors shows neither `newlogd` (pid 2954) nor `vector` (pid 3077) currently holds any fd on the `devKeep_sink.sock` / `devUpload_sink.sock` listening sockets (inodes 8899/8897) — nothing is connected to drain newlogd's output into vector's upload pipeline, so logs (including the downloader's `"transport handlers: 1"` notice that the test waits for) never reach the controller.

This is a **known, recurring issue**: the identical fingerprint (same test, same failure message, device-side newlogd/vector pipeline stall) previously occurred on 2026-12-06 (run #109), 2026-12-08 (run #119), and again just last night, 2026-12-12 (run #130) — all logged in the ledger — plus an earlier, differently-attributed 2026-12-25... (2026-11-25) occurrence of the same test/symptom. Tonight's failure does not share a cause with anything else in this run (it's the only entry so far); it's the fourth consecutive-ish recurrence of this specific bug since 2026-12-06, now four nights deep without a fix.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

Broker host is healthy (10% CPU, no swap, ample free storage/memory) with only 4 sessions — ruling out environment overcommit.

###### Root cause

Live inspection confirms `baseosmgr` on device "edge-dev" has again hung permanently mid-install: after reaching `doBaseOsActivate` → `installWorker`/`WriteToPartition IMGB, /dev/vda3`, it logged `Waiting for image to be mounted` at `03:39:46.593` and has produced **zero further log lines since** (checked live, ~19 minutes later at `03:58:45`), while `zedagent`/`zedrouter` continue logging normally in the same period — confirming a localized stall, not a general device freeze. `zedbox` (pid 2872) is alive and sleeping (not crashed/panicked), and `/dev/vda3` exists but shows no mount, consistent with the process stuck waiting on a mount that never completes. The broker host is healthy (10% CPU, no swap, 695 GiB free RAM, plenty of storage), ruling out host overcommit.

This is a **known, recurring issue**: the identical `TestEVEUpgradeKVMtoKVMWithOCIDatastore` test has now failed with this same `baseosmgr` install/activate hang on three consecutive nights — 2026-12-12 (run #130, stalled in `validatePartition`), 2026-12-13 (run #136, stalled right after `WriteToPartition` at "Waiting for image to be mounted"), and tonight 2026-12-14, stalled at the exact same "Waiting for image to be mounted" point as last night. Each night the stall point has been at or just past the same functional boundary (base-os content-tree activation → partition write → mount), strongly suggesting this is the same underlying EVE bug persisting across commit `659fa781` rather than a new or environment-caused failure.

## [2026-12-13 -- 0.0.0-16.0-stable-659fa781 (run #136)](https://github.com/lf-edge/eve/actions/runs/49059214252)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/136/)

### TestDeviceConnectivitySuite: failure analysis

#### TestStaticIPv4Only

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 3): timed out waiting for LastProcessedConfig >= 2026-12-13 03:23:28.600883395 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The device switched from DHCP (`172.20.20.123`, used by the immediately-preceding `TestDHCPIPv4Only`, which passed) to the static IP `172.20.20.100` specified in config version 3. NIM applied the new static IP cleanly at 03:23:34 (`dhcpcd --static ip_address=172.20.20.100/24...` finalized), and `/config`, `/info`, and `/newlogs` traffic from the device continued normally throughout on the new IP per `adam-stdout`. However, `adam-stdout`'s `/metrics` traffic went completely silent from 03:23:15 until 03:25:32 — exactly the test's 2-minute wait window. The device's own log explains why: at 03:25:32.793 zedagent logged `sendMetricsProtobufByURL status 0 failed: ... send via eth0 with src IP 172.20.20.123: ... context deadline exceeded (Client.Timeout exceeded while awaiting headers)`, immediately followed by `publishMetrics handler in zedagentmetrics took a long time ... 120`. So the metrics-publish path kept trying to bind its outbound connection to the now-gone DHCP source address `172.20.20.123` instead of the new static `172.20.20.100`, hung for the full 120s client timeout, and only succeeded once it retried (at 03:25:32, in the new config's `172.20.20.100`). Since `LastProcessedConfig` is carried inside that same `DeviceMetric` message, the controller had no way to see it had already been correctly updated (confirmed by Adam's locally-stored metrics snapshot at 03:25:32, which already shows `lastProcessedConfig` matching the version-3 timestamp) until that stuck POST finally cleared — right as the test gave up.

This looks like a genuine EVE bug: zedagent's zedcloud client for the metrics-report path caches/binds a stale source IP across a DHCP→static reconfiguration, while the config/info/newlogs paths re-resolve correctly. I found no matching entry in `live-ledger.md` (no prior `TestStaticIPv4Only` failures, and no `sendMetricsProtobufByURL`/stale-source-IP signature anywhere in the ledger), so this is a new, not previously recorded, failure mode. Broker status wasn't checked since the live device evidence already fully explains the timing; nothing suggests host overcommit is involved.

### TestLPSSuite: failure analysis

#### TestRadioSilence

##### Failure

```
Timed out waiting for device "edge-dev" to reboot
```

##### Claude's conclusion

I have enough evidence to write the root cause.

**Root cause:** `TestRadioSilence`'s final step requested a controller-initiated reboot at 03:14:30; the device acknowledged (state→`REBOOTING`, app `HALTING`→`HALTED` by 03:15:03) and the kernel/linuxkit boot proceeded completely normally through containerd startup and all `onboot`/service-shim reconnects, reaching the console login prompt at 03:16:29 — but it has sat there completely idle ever since (console output unchanged, confirmed on two separate checks ~4 minutes apart). Live right now, `evetest eve ssh` and `evetest eve collect-info` both fail with "failed to detect any IP address for EVE device," and the SDN's own ARP/neighbor table shows only a `STALE` IPv6 link-local entry for the device's MAC on `br-bridge0` — no IPv4 ARP entry, no fresh traffic — meaning eth0 never came back up and pillar/zedrouter/NIM evidently never progressed far enough post-boot to request a DHCP lease, despite getty/login succeeding. There's no kernel panic, oops, or repeated-reboot signature in the console (ruling out the previously-documented containerd-socket reboot-loop), and the broker host itself is healthy (5% CPU, load 2.3, 78% of RAM assigned, no swap pressure), so this doesn't look like host overcommit either. I found no prior `TestRadioSilence` entries in the ledger and no entry matching this specific "clean single boot to login, then total silence/no network" signature — it echoes the general theme of post-reboot device unresponsiveness seen in other tests (`TestDevLocalInfo` on 2026-11-30, a containerd-socket reboot loop; `TestDNSFunctionality` yesterday, a total post-NI-config network blackout), but the proximate mechanism here (successful boot, dead network/pillar afterward) doesn't match either of those, so I'm treating it as a new, not-yet-recurring failure mode rather than a confirmed repeat.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

###### Root cause

Live inspection shows `baseosmgr` on device "edge-dev" permanently stalled mid-install: after the base-os content tree reached `LOADED`, `doBaseOsActivate` started the install worker (`installWorker to install ... to IMGB`, `WriteToPartition IMGB, /dev/vda3`) and logged `Waiting for image to be mounted` at `03:19:22.296` — and that is the *last* `baseosmgr` log line in the full tail of device logs through now (~23 minutes later, well past the test's timeout). Simultaneously, `volumemgr` logged a tight burst of ~15 `updateVolumeStatusFromContentID(...) NOT FOUND` warnings within a 40ms window at `03:19:22.3xx` and then also went silent for that content ID — consistent with a stuck pubsub/channel handshake between `baseosmgr` and `volumemgr` right after content-tree activation, not a disk problem: I confirmed `/dev/vda3` already contains a valid squashfs superblock (`hsqs` magic), so the actual write to the partition completed, it's the control-flow afterward that never advances. `zedbox` (pid 2868) is still alive and accumulating CPU, and no process is blocked in D-state on I/O, so this is a logical/goroutine-level hang inside the running process, not a crash or disk stall. The broker host is healthy (3% CPU, 78 GiB free RAM, plenty of free storage, only 4/10 sessions), ruling out an overcommitted-environment cause.

This is a **known, recurring issue**: the exact same test, same commit (`659fa781`), failed with the same symptom (silent `baseosmgr` hang during base-os install/activate, `BaseOsStatus` stuck `LOADING`, device never reboots) in last night's run (2026-12-12, run #130), where the hang was pinned one step earlier (right after entering `validatePartition`). Tonight it progressed one step further (through `validatePartition`/`WriteToPartition`, with the write itself completing) before stalling at the same functional boundary — i.e., installing/activating the new base-os image. This looks like the same underlying bug recurring for a second consecutive night rather than a new failure mode. No PR diff was provided for this investigation.

## [2026-12-12 -- 0.0.0-16.0-stable-659fa781 (run #130)](https://github.com/lf-edge/eve/actions/runs/48922500088)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/130/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.000s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

**Root cause:** Confirmed live — the same device-side `newlogd`→`vector` log-pipeline stall documented on 2026-12-06 and 2026-12-08. After the test's reboot (device ONLINE at 03:20:55, boot time 03:20:00), `newlogd` began logging `keepSockWriter`/`uploadSockWriter dropped N logs due to a write error: buffer full` starting at 03:21:29, with drop counts doubling 1→2→4→…→4096 (identical signature to the two prior nights). Live inspection shows the local newlog collect file `/persist/newlog/collect/dev.log.keep.821753850` stopped growing at 03:20:42 and still hadn't advanced 6 minutes later at 03:26:51, and a full `/proc/*/fd` scan shows `vector` (pid 3036, running) holds no file descriptor on `/run/devKeep_sink.sock` or `/run/devUpload_sink.sock` — nothing is draining newlogd's output. `zedbox`/downloader (pid 2920) is alive and actively handling DNS/DPC updates, so this isn't a pillar hang; the `"zedUpload transport handlers: 1"` Notice line was very likely emitted locally but dropped by the stalled pipeline before ever reaching the controller, exactly as the test observed (empty log result from `device.GetLogs`).

This is a **known, recurring issue**: first seen with this exact newlogd/vector-stall mechanism on 2026-12-06 (run #109), recurred on 2026-12-08 (run #119), and now recurs again today — three occurrences of this identical fingerprint (plus an earlier 2026-11-25 occurrence of the same test/symptom, then attributed to slow Adam-side log ingestion rather than this local pipeline stall). No PR diff was provided for this investigation.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```
timed out after 5m0.000315075s (excluding download) waiting for app "0f25e9ed-e6db-422b-a2e2-d4474a2fb269" () on device "edge-dev" to reach RUNNING state (last state: INVALID)
```

##### Claude's conclusion

###### Root cause

The test got through its first three phases fine (DPC-fallback-on-broken-DNS verified at 03:16:13), then in Phase 4 the harness pushed a new device config (version 3) adding the `local-ni` network instance (on `ethernet1`, a shared mgmt+app port) plus the `dns-test-app`. Adam's log (`adam-stdout`) shows the device's **last ever successful request was at 03:16:16** (an `/info` call); `gotest.json` shows the NI transitioning `UNSPECIFIED -> INIT` at 03:16:16 and then nothing — the app never left `INVALID` and the NI never left `INIT` for the full 5-minute wait.

Live right now, this is confirmed as an ongoing total outage, not a stale log: `evetest eve metrics`/`info` both return data frozen at device uptime 144s (i.e. ~03:16, over 9 minutes ago, vs. ~700s actual elapsed), `evetest eve ssh` fails with "failed to detect any IP address for EVE device" (the broker can no longer locate the device at all), and 15s of `evetest eve logs -f` produced zero new lines. Yet the surrounding infrastructure is healthy: `evetest sdn status` shows no SDN errors, and from the SDN host I confirmed the tunnel to the broker/Adam is fully functional (`ping` and a raw TCP connect to the controller's literal IP `245.245.245.245:443` both succeed instantly). So the controller and network fabric are reachable — the EVE device itself has gone completely silent across *all four* interfaces (not just the one with the intentionally-broken `bad-dns3`), right at the moment it began applying the new NI config on the shared mgmt/app port `ethernet1`.

This looks like NIM/zedrouter getting stuck or breaking all networking while reconciling the `local-ni` network instance on a port also used for management, rather than a DNS-specific bug. I found no prior ledger entry for `TestDNSFunctionality`, so this is not a previously known/recurring failure in this suite, though it echoes a past, unconfirmed theme from 2026-11-xx (`TestSwitchNetworkInstanceSuite`/`TestSwitchNIDeletedWithAppsAttached`) where NIM applying NI-related iptables/ACL rules on a mgmt interface coincided with a network "black hole" — suggestive but not proven to be the same underlying bug. No PR diff was provided for this investigation.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-16.0-stable-659fa781-kvm-amd64
```

##### Claude's conclusion

This background task (170s live-tail of device logs filtered for `baseosmgr`) has now completed — it ended at the same 960-line mark with no new output beyond the `03:18:59.509` `validatePartition(...)` line, reconfirming that `baseosmgr` has produced no further log activity in real time. This doesn't change my conclusion, just adds a second independent confirmation of the stall.

**Root cause (final):** `baseosmgr` on device "edge-dev" hung permanently after logging entry into `validatePartition(081d1c96...)` at `03:18:59.509`, right after the base-os `ContentTreeStatus` reached `LOADED`/100%. Two independent live tails of the full device log (run minutes apart) both stop at that identical line with zero new output since, and as of now (~30 minutes later) `BaseOsStatus` is still live-stuck at `LOADING` with no error, the device never rebooted, and the broker/host show no resource contention. This is a genuine, ongoing silent hang in EVE's `baseosmgr`, distinct from the ledger's known slow-unpack/`CREATING_VOLUME` timeout flakes, and I found no matching prior entry in the ledger — this looks like a new, previously unrecorded failure mode.

## [2026-12-11 -- 0.0.0-16.0-stable-659fa781 (run #124)](https://github.com/lf-edge/eve/actions/runs/48702458546)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/124/)

### TestAppNICsSuite: failure analysis

#### TestAppNICsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

The broker at 10.208.13.88:50221 is still unreachable right now (same i/o timeout), confirming this is a live, ongoing connectivity outage rather than a transient blip that already cleared.

**Root cause:** `TestAppNICsSuite`'s harness failed in its very first setup step — dialing the evetest-broker's gRPC endpoint at `10.208.13.88:50221` to provision VMs — which timed out after ~20s (`i/o timeout`), before any EVE device or SDN was ever created (`evetest status`/`eve info`/`sdn status` all confirm nothing was provisioned). This isn't a stale symptom: `evetest broker status` run live, right now, still fails with the identical dial timeout to the same host/port, so the broker (or the network path to it) is presently unreachable, not just momentarily slow at 03:10. This is a pure infrastructure/provisioning failure with no pillar, Adam, or SDN involvement — Adam itself started up fine locally per `adam-stdout`. I checked `live-ledger.md` for this exact signature (`10.208.13.88`, `50221`, broker dial `i/o timeout`) and found no prior occurrence, so this is a new failure mode, though thematically similar to other previously-logged broker/Proxmox-host provisioning issues (e.g. `qmcreate`/lock-file stalls on `farfalle`) — this looks like the specific broker host at `10.208.13.88` is down or network-isolated right now rather than a VM-lifecycle lock contention issue like those.

### TestAppRoutingSuite: failure analysis

#### TestAppRoutingSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

None of the prior `TestAppRoutingSuite` entries match — they're all about NI route-convergence races or app SSH reachability, after a device was already up. This failure is categorically different (pre-provisioning broker-dial timeout, no device ever created), so it's a new failure signature not previously in the ledger.

I have enough evidence to write the root cause now.

**Root cause:** `TestAppRoutingSuite` failed at harness init (`harness.go:919`, 20 seconds into the run, before any EVE device or SDN was provisioned) while dialing the evetest-broker's gRPC endpoint at `10.208.13.88:50221`, getting `i/o timeout`. This isn't a stale log artifact — reproducing live right now, both `evetest status` and `evetest broker status` fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout`, and `evetest eve`/`evetest sdn status` confirm no device or SDN client was ever created for this run. So the failure is isolated to network reachability (or the broker process itself) on the path from this runner to the broker host — not an EVE/pillar/SDN defect, since nothing EVE-side ever got a chance to start. I checked `live-ledger.md` for this suite's prior entries (2026-12-04, 2026-11-30, 2026-11-26, 2026-11-25, 2026-11-21) and none show this signature — they're all post-provisioning NI-convergence races or SSH-reachability flakes on an already-running device — so this specific broker-unreachable-at-init failure is new, not a previously known/recurring issue. I can't tell from here whether the broker host is down, overloaded, or there's a network partition between the runner and it; `evetest broker status` itself can't be used to check since it requires the same broken connection.

### TestAppsSuite: failure analysis

#### TestAppsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure happened before any provisioning began: `gotest.json` shows the suite started at 03:20:29 and died just ~21s later at 03:20:50, and both `evetest status` and `evetest broker status`, run live right now, independently fail with the identical error — `dial tcp 10.208.13.88:50221: i/o timeout` — confirming the evetest-broker service at that address is currently unreachable, not just slow for this one RPC. `evetest status` confirms "No EVE devices found" and `adam-stdout`/`adam-db` show the local Adam controller started fine but never received any device activity, meaning setup never got far enough to request a VM from the broker, let alone touch EVE/pillar or the SDN. This is a pure client→broker network/connectivity failure at the earliest setup phase.

This is a brand-new failure signature: I checked the full `live-ledger.md` (all 795 lines) for this broker host/port, for "failed to connect to the broker", "dial tcp", "Unavailable", and "i/o timeout" against a broker — no prior entry matches. Past broker-related failures (e.g. the `farfalle` Proxmox host entries from 2026-11-24) got far enough to submit a `qmcreate` task and then stalled on Proxmox-side locks/timeouts — a materially different signature from this one, where the RPC connection to the broker itself never completes. So this does not share a root cause with any previously logged issue, and there's no other failure earlier in this run to correlate it with either.

I can't determine *why* the broker host became unreachable (could be the broker process down, host down, or a network/firewall path issue) without access to the broker host itself, which is outside what's visible from this client/device-side investigation.

### TestControllerFaultsSuite: failure analysis

#### TestControllerFaultsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

I've now reviewed the full ledger. No prior entry matches this signature (a direct `evetest-broker` gRPC connection timeout at setup/Init time, before any device or SDN VM is provisioned) — all prior `TestControllerFaultsSuite` and broker-related entries involved Proxmox VM lifecycle issues (stuck locks, orphaned VMs) or in-test timing races, not an outright unreachable broker host.

###### Root cause

The suite never got past `evetest.Init`'s very first step — dialing the evetest-broker's gRPC endpoint at `10.208.13.88:50221` — which timed out after the harness's ~20s dial window (`harness.go:919`, 03:20:28→03:20:48). This is confirmed independently right now: both `evetest status` and `evetest broker status` fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, and `evetest sdn status` reports "SDN client is not initialized" — i.e. no EVE device or SDN VM was ever requested/created this run (only the local Adam controller, image/OCI/SFTP/TFTP servers came up, all on the runner itself). This rules out anything EVE/pillar-side (nothing to inspect — no device exists) and points instead to the broker host/network being unreachable from this runner at the time of the run.

This does not match any failure previously recorded in `live-ledger.md` (checked all entries back to 2026-11-21); the closest related entries are Proxmox-side VM-lifecycle/lock-contention problems on host `farfalle` (2026-11-24) and orphaned-SDN-VM cascades (2026-11-23), but those occurred *after* a successful broker connection, during device/VM provisioning — this failure is a layer earlier, a complete inability to reach the broker's gRPC service at all. This looks like a new, standalone infrastructure/network blip (broker host down, broker process not listening, or a network path outage) rather than a recurring or product-code issue.

### TestDeviceConnectivitySuite: failure analysis

#### TestDeviceConnectivitySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Adam only initialized locally — no device or SDN was ever created, confirming the failure happened entirely during the harness's initial handshake with the broker, before any EVE/SDN provisioning began.

###### Root cause

This is a pure harness-to-broker infrastructure failure, not an EVE/SDN/test-logic issue. `gotest.json` shows Adam, the image/OCI/SFTP/TFTP servers all started locally within the harness in the first ~2s, then the test spent the full 20s timeout trying to reach the broker at `10.208.13.88:50221` before failing with a gRPC dial `i/o timeout` — no device or SDN VM was ever created (`evetest status` confirms "No EVE devices found"). Live, right now, `evetest broker status` fails with the exact same `dial tcp 10.208.13.88:50221: i/o timeout` error, proving the broker is still unreachable from this session and this isn't a stale/transient blip that's since cleared — it's an ongoing network or broker-host outage. I searched `live-ledger.md` for this exact signature ("failed to connect to the broker", this IP/port, or this `i/o timeout` pattern) and found no prior occurrence — this is new to this run, not a previously known/recurring issue, and distinct from the unrelated `sdn-6b66f6e9`-orphan or host-overcommit failures logged on other nights. Since no device/SDN exists for this run, there's nothing else to correlate it with within this run either.

### TestDiagSuite: failure analysis

#### TestDiagSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure occurred in `Init()` (`evetest/harness.go:919`) at the very first network call the harness makes — `brokerClient.Connect()` to the broker's gRPC endpoint at `10.208.13.88:50221`, which failed with a transport-level `code = Unavailable ... dial tcp ... i/o timeout` after waiting out the full 5-minute `brokerConnectTimeout`. This is a true TCP-level dial timeout, not a gRPC/application error — i.e. nothing ever answered on that port, distinct from the gRPC `code = Unknown` application errors seen elsewhere in the ledger.

Because the broker connection never succeeded, no EVE device or SDN was ever provisioned (`evetest status` reports "No EVE devices found"), so there's no device/SDN-side evidence to examine — the problem is entirely on the broker/network path. Re-running `evetest broker status` live, right now, reproduces the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, confirming this is an ongoing outage, not a one-off flake that already cleared.

I searched `live-ledger.md` for this exact signature (`failed to connect to the broker`, `50221`, `Unavailable`) and found no prior occurrences — all previous broker-related ledger entries involve a *successful* connection to the broker followed by Proxmox-side VM create/destroy lock contention on host `farfalle` (`code = Unknown`, `qmcreate`/`qmdestroy` lock timeouts). So this is a new failure mode, not a recurrence of the known `farfalle` lock-contention issue, and it doesn't share a root cause with any prior entry.

Since the broker itself is unreachable (not just slow), `evetest broker status` can't report host CPU/memory/VM data for corroboration — the outage appears to sit below that service, most likely a network/routing problem to `10.208.13.88` or the broker process being down, rather than host overcommit.

### TestHardwareSuite: failure analysis

#### TestHardwareSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

`TestHardwareSuite` never got past its very first setup step. `gotest.json` shows the harness started, spun up Adam/image-server/etc., and then 20 seconds later (harness.go:919, inside `evetest.Init()`) failed with `failed to connect to the broker at 10.208.13.88:50221: ... dial tcp 10.208.13.88:50221: i/o timeout` — no EVE device or SDN was ever created (`evetest status` confirms "No EVE devices found"), so this is not a device/pillar/network-emulator issue at all.

I confirmed this live: running `evetest broker status` independently, moments later, hit the *exact same* dial timeout to `10.208.13.88:50221`. That means the broker control-plane itself is currently unreachable from this runner (not just for this one test's RPC) — an I/O timeout (packets silently dropped) rather than "connection refused" points to the broker host being down, overloaded, or a network partition between here and it, rather than a crashed-but-reachable service.

I checked `live-ledger.md` for this signature (`broker at`, this IP/port, `dial tcp ... i/o timeout`, `code = Unavailable`) and found no prior occurrence — this is a new failure type, not a previously known/recurring issue. It also doesn't share a root cause with any other failure in this run, since this is the only test that ran and it failed before any EVE/SDN infrastructure was ever provisioned.

I was unable to run raw network diagnostics (ping/nc/`ip route`) from this sandbox to further pinpoint whether the broker host itself is down versus a routing/firewall partition — the evidence above (two independent, back-to-back gRPC dial timeouts to the same broker) is what's available to go on.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetworkInstanceSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This is not a test-logic or EVE-device failure at all — it failed before any EVE device or SDN VM was ever requested. The harness's own gotest.json shows the local Adam/image/OCI/SFTP/TFTP servers came up fine at 03:09:42–43, then nothing happens for 20 seconds until `harness.go:919` fires with `failed to connect to the broker at 10.208.13.88:50221: ... dial tcp 10.208.13.88:50221: i/o timeout` — a gRPC *dial* timeout to the evetest-broker's control-plane endpoint, not an RPC the broker answered with an error. Live checks right now reproduce the exact same timeout: both `evetest broker status` and `evetest status` fail identically after a 20s hang, confirming the broker is still unreachable from this runner at this moment, not just at the time of the original failure. Since setup never got far enough to provision a device or SDN, there is no EVE/pillar-side evidence to inspect (`evetest status` reports "No EVE devices found").

This does not share a cause with any other failure in this run (it's the only test in this suite run, and it failed at Init). Checking `live-ledger.md`, every prior broker-related entry involved the broker *responding* with an error (Proxmox `qmcreate`/`qmdestroy` lock timeouts, "device already exists", etc.) — none show a bare TCP/gRPC dial-level `i/o timeout` to the broker's control port. So this specific signature (broker host/network unreachable at the transport level) is new, not a previously recorded/recurring issue. No PR diff was provided for this investigation.

### TestPcibackErrorSuite: failure analysis

#### TestPcibackErrorSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This suite never got anywhere near EVE/pillar — it failed during harness `Init`, 20s after starting, while trying to reach the **evetest-broker's gRPC endpoint** (`10.208.13.88:50221`), not a Proxmox host or a device. `gotest.json` shows `evetest status` immediately reports "No EVE devices found," confirming no VM was ever provisioned.

Live reproduction confirms this is an ongoing, persistent outage, not a one-off flake: both `evetest status` and `evetest broker status`, run live just now, fail with the exact same `dial tcp 10.208.13.88:50221: i/o timeout`, and a second retry of `evetest broker status` ~45s later fails identically — the broker control-plane endpoint is still unreachable right now.

I searched `live-ledger.md` for this signature (`50221`, `i/o timeout`, `10.208.13.`, "broker" connection failures) and found no prior match. The ledger's many past broker-related entries are all about a different layer — Proxmox host overcommit, `qmcreate`/`qmdestroy` lock contention, or registry/image-resolve stalls on specific VMs — never a failure to reach the evetest-broker gRPC service itself. So this is a **new, previously unseen failure mode**: the broker host/process at `10.208.13.88:50221` is itself unreachable (network partition, broker process down, or firewall/routing change), rather than any EVE, pillar, or test-logic defect.

No PR diff was given for this investigation, so no RELATED line.

### TestPortScanSuite: failure analysis

#### TestPortScanSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Confirmed — the broker is still unreachable now, ~90 seconds after the first attempt, ruling out a one-off transient blip.

###### Root cause

`TestPortScanSuite`'s setup never got past contacting the `evetest-broker` service — within 23 seconds of test start (03:10:15–03:10:38), before any EVE device or SDN was provisioned, `evetest.Init` failed dialing `10.208.13.88:50221` with an `i/o timeout`. This is not a transient blip: querying the broker live right now (`evetest broker status`, `evetest status`), ~90+ seconds after the original failure, still times out identically, and `evetest instances`/`evetest status` confirm no EVE device was ever created for this suite — so there's no device/SDN evidence to inspect, the failure is entirely upstream of EVE itself. Adam (the local controller) started up fine seconds earlier, so only the connection to the remote broker host (the Proxmox/VM-provisioning host, not the local harness) is affected. I checked `live-ledger.md` for this exact signature (`i/o timeout`, `dial tcp`, broker gRPC `Unavailable`) and found no prior occurrence — this is a new failure signature, not a previously documented recurring issue, though other nights have shown unrelated broker/Proxmox host issues (VM-lock contention, overcommit) that point to this same broker host being occasionally flaky. Since no device was provisioned, this doesn't share a root cause with any other failure logged tonight, and without network access to the broker host from this environment I can't determine whether it's down, network-partitioned, or overloaded — only that it's currently unreachable on port 50221.

### TestSecuritySuite: failure analysis

#### TestSecuritySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure occurred before any EVE device or SDN was ever created — `evetest status` reports "No EVE devices found," and the harness died 20 seconds into the run while still in its initial `Init()` step (`harness.go:919`), trying to request VMs from the evetest-broker. The error — `dial tcp 10.208.13.88:50221: i/o timeout` — is a broker-connectivity problem, not a device/test issue.

Live confirmation: running `evetest broker status` and `evetest status` against this still-paused session right now reproduces the exact same `i/o timeout` dialing `10.208.13.88:50221` — the broker is still unreachable, not just transiently at test start. Since this happened before device/SDN provisioning, there are no device logs, SDN logs, or app state to inspect; the fault is entirely in the network path or broker process between this runner and `10.208.13.88:50221`.

This exact signature (broker dial timeout at startup, no devices ever created) does not appear anywhere in `live-ledger.md` — it's a new failure, not a previously known/recurring issue, and unrelated to any of the ledger's prior patterns (log-pipeline stalls, SSH/registry TCP black-holes, host overcommit, NI convergence races).

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetworkInstanceSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure happened during test `Init` (`harness.go:919`), roughly 20 seconds after Adam and the image/OCI servers came up, while the harness tried to dial the evetest-broker's gRPC service at `10.208.13.88:50221` to provision the EVE device VM — before any EVE device or SDN instance was ever created (`evetest status` reports "No EVE devices found", and there's no eve/sdn artifact data to inspect, confirming setup never got that far).

Live reproduction confirms this isn't a one-off blip from test time: right now, both `evetest status` and `evetest broker status` against this same paused instance fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` / `rpc error: code = Unavailable` error, meaning the broker host is still unreachable on that gRPC port at this moment. (Other raw network probes like `ping`/`nc`/`ip route` were blocked by the sandbox's approval gate, so I couldn't independently confirm host-level reachability beyond the evetest CLI's own gRPC dial.)

I searched `live-ledger.md` for this signature (`i/o timeout`, `dial tcp`, `Unavailable`, `failed to connect to the broker`) and found no prior occurrences — this exact failure mode (inability to even reach the broker's control-plane port) hasn't been logged before. It's also distinct from the ledger's previously-documented Proxmox issues (VM-create/destroy lock contention, orphaned VMs) since those all got far enough to dial the broker successfully and start `qmcreate`/`qmdestroy`; this one fails earlier, at the gRPC connection itself. This looks like a new broker-host/network outage rather than a recurring EVE/pillar product bug, though I can't pin down the exact cause (broker process down, host down, or a network path issue) from what's available here.

### TestTelemetrySuite: failure analysis

#### TestTelemetrySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

I have enough evidence to conclude.

###### Root cause

This suite never got past harness setup: `evetest status` shows "No EVE devices found," and `gotest.json` confirms the failure hit 20s after the harness started up — trying to reach the broker at `10.208.13.88:50221` and getting `rpc error: code = Unavailable ... i/o timeout`. This is **not** a device/SDN/product issue; no EVE device or SDN client was ever created, so there's no pillar/EVE-side log evidence to examine.

Live reproduction confirms the problem is still ongoing right now: re-running `evetest broker status` directly against the live broker fails with the identical error after the identical ~20s gRPC dial timeout, and `evetest instances` shows this is the only instance currently running (so there's no competing suite to correlate with or blame for overload). The broker (host `10.208.13.88`, port `50221`) is simply unreachable at the network level from this runner — the broker process itself may be down, its port unlistening, or a network/firewall path between the runner and that broker is broken — but I can't pin down which without network-diagnostic commands (ping/`ip route`/raw TCP), which require approval I don't have in this unattended run.

I checked `live-ledger.md` for this exact signature (`broker at`, `dial tcp`, `i/o timeout` against the broker/gRPC address) across all prior nights and found no match — the closest related entries are unrelated Proxmox `qmcreate`/lock-contention failures on host `farfalle` (2026-11-26/27) that also happened before any device was created, but those are a different host and a different failure mode (VM-creation lock timeout vs. this suite's outright broker-unreachable). So this specific "can't dial the broker at all" failure is **new, not a previously recorded recurring issue**, and there's no earlier failure in tonight's run to share a root cause with (this is the only failing suite seen so far).

### TestUpgradeSuite: failure analysis

#### TestUpgradeSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened during harness setup, before any EVE device existed — `gotest.json` shows the local parts of setup (Adam controller, image/OCI/SFTP/TFTP servers) all started fine by `03:09:42`, then the harness tried to request a device VM from the remote broker at `10.208.13.88:50221` and that dial simply hung and timed out 20s later (`03:10:02`) with `dial tcp 10.208.13.88:50221: i/o timeout`. Live right now, `evetest broker status` and `evetest status` both fail with the identical `i/o timeout` dialing that same broker address, confirming this isn't a one-off blip from earlier but an ongoing, present-tense broker-connectivity outage — the broker process/host itself appears unreachable over the network right now, not just slow. Because the broker was never reached, no EVE device or SDN instance was ever provisioned (`evetest status` reports "No EVE devices found"), so there's no device/SDN-side log evidence to add — the entire failure surface is the broker connection itself. I checked `live-ledger.md` for any prior broker-dial-timeout/`50221`/`i/o timeout` signature and found none — this specific "can't even reach the broker's gRPC endpoint" failure has no earlier entries, so it is a new occurrence, not a previously known/recurring issue (distinct from the Proxmox VM-create/destroy lock-contention issues logged on 2026-11-21/22/23, which are a different failure mode where the broker itself was reachable but individual VM operations hung).

## [2026-12-08 -- 0.0.0-16.0-stable-e2e8fca2 (run #119)](https://github.com/lf-edge/eve/actions/runs/47975282879)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/119/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.002s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

Host is healthy (20% CPU, 75% memory assigned, no swap) — ruling out broker overcommit as the trigger.

###### Root cause

Live evidence confirms a newlogd→vector log-pipeline stall, independent of the test's own logic. The device rebooted and came back ONLINE at 03:19:05. At 03:19:47 (≈90s after boot), `newlogd` (pid 2868) began logging `"writelogFile: keepSockWriter/uploadSockWriter dropped N logs due to a write error: buffer full, dropping log"`, with drop counts doubling (1→2→4→8…→4096, continuing past collection time). Scanning every process's open file descriptors live on the device shows **only newlogd itself** holds the `devKeep_sink.sock`/`devUpload_sink.sock` inodes (8076/8078) — `vector` (pid 3031, confirmed running) is not connected to either, meaning nothing is draining newlogd's output. Consistent with this, the newlogd collect file (`dev.log.keep.3147369104`) stopped growing at `03:18:55` (msgid 2866) and has not advanced since, and the Adam controller has received exactly one device log line since the reboot. The downloader itself (`zedbox` pid 2910) is alive and functioning normally (handling DNS/DPC updates by 03:19:48), so its Notice-level `"zedUpload transport handlers: 1"` startup line was very likely emitted locally but dropped by this stalled pipeline before ever reaching the controller — exactly what the test is blocked waiting on via `device.GetLogs`.

This is the **same known/recurring issue** already logged in the ledger for **2026-12-06 (run #109)**, same test, same exact signature (newlogd buffer-full drops starting ~90s post-reboot, vector/sink sockets unconnected, controller log stream going silent). It did not occur in last night's run (2026-12-07, a different suite/test failed), so it's intermittent but has now recurred a second time with an identical fingerprint — reinforcing that night's conclusion that this is a device-side log-pipeline defect (newlogd/vector reconnection after reboot) rather than a controller-side slowness or test-logic issue.

## [2026-12-07 -- 0.0.0-16.0-stable-e2e8fca2 (run #114)](https://github.com/lf-edge/eve/actions/runs/47739309006)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/114/)

### TestAppsSuite: failure analysis

#### TestVMAppPurgeAfterPowerCycle

##### Failure

```

Timed out after 960.951s.
The function passed to Eventually failed at /evetest/tests/apps/purge_helpers_test.go:136 with:
expected a published AppInstanceStatus for the app
Expected
    <bool>: false
to be true
```

##### Claude's conclusion

###### Root cause

The app itself recovered fine from the second reboot — `gotest.json` shows `purge-app` already back in `RUNNING` by 03:53:57, and Adam's access log confirms `edge-dev` kept exchanging `/config`, `/metrics`, `/info`, and `/newlogs` with the controller every few seconds continuously from 03:54:00 through 04:09:58, the exact second the test finally gave up — so the device, pillar and its network stack were alive and healthy the whole time. The failure is isolated to the harness's own SSH path: two SSH connects to `172.20.20.123:22` succeeded right after the reboot at 03:53:58, and then the harness's attempt to read `/run/zedmanager/AppInstanceStatus/<uuid>.json` over that session simply never returned any further "Connected to endpoint" log line until the whole 960.951s `Eventually` budget expired and the stuck ssh/cat process was killed (`ReadFile: ... signal: killed: ... Operation timed out`) — i.e. a single SSH data connection silently black-holed while everything else (HTTPS traffic to the controller) kept flowing normally. Device logs show nothing abnormal in that window besides the routine, quickly-resolved post-reboot "Device integrity token mismatch" retries (resolved by 03:54:12) — no panic, watchdog reset, OOM, or further reboot. SSH works fine right now live on the device, and the broker host is not overcommitted (19% CPU, 77% memory assigned, no swap), ruling out host contention.

This looks like the same class of issue the ledger has repeatedly documented — a specific TCP connection getting silently black-holed (likely an SDN connection-tracking/NAT issue) while new/other connections on the same device keep working — previously seen against the test registry (`192.168.170.2:5000`) across many nights (2026-11-23 through 2026-12-05). However, `TestVMAppPurgeAfterPowerCycle` and this SSH/port-22 manifestation of the black-hole have no prior entries in `live-ledger.md`, so this specific test/connection is a new occurrence of a recurring infrastructure pattern, not a previously confirmed instance of this exact failure.

## [2026-12-06 -- 0.0.0-16.0-stable-e2e8fca2 (run #109)](https://github.com/lf-edge/eve/actions/runs/47600989359)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/109/)

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.001s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

###### Root cause

Live evidence shows this is a genuine device-side log-pipeline stall, not merely a slow controller as previously diagnosed. On `edge-dev`, `newlogd` began logging `"writelogFile: keepSockWriter dropped ... buffer full, dropping log"` and the matching `uploadSockWriter` error starting at `03:19:50` (90s after the test's reboot completed at 03:18:23), with drop counts doubling (512→1024→2048→4096) — a sign the downstream consumer stopped draining. Confirming this, `/persist/newlog/collect/` has not rotated/created a new log file since `03:19` even though `memlogd`/`logread` shows agents (including `downloader`) actively still logging past `03:28`, and `/proc/net/unix` shows vector's `devKeep_sink.sock`/`devUpload_sink.sock` (where the final, post-filter log stream should be consumed) sitting unconnected — nothing is reading from them. Adam's own access log for this device corroborates it precisely: `/newlogs` POSTs arrive steadily every few seconds through `03:19:53` and then stop completely, while `/config`, `/metrics`, and `/info` requests continue normally through `03:30+` — i.e., only the log-upload path is wedged, not general device↔controller connectivity (which the test's one surviving "live" management port, eth4, keeps healthy throughout). This means the `downloader`'s `"zedUpload transport handlers: 1"` log line (which `pkg/pillar/cmd/downloader/downloader.go:578` emits unconditionally on every agent start) is very likely stuck/dropped locally and will never reach Adam, rather than merely arriving late.

This is the same test/failure signature recorded in the ledger once before, on **2026-11-25** (run #53), but that entry attributed it to slow Adam-side log ingestion during a post-reboot burst. Tonight's live evidence points to a different, more specific device-side mechanism — a stalled newlogd↔vector socket pipeline causing outright local log loss shortly after this test's reboot — so while it's a recurring test failure, the underlying trigger looks distinct (and arguably more serious) than what was concluded last time.

## [2026-12-05 -- 0.0.0-16.0-stable-e2e8fca2 (run #104)](https://github.com/lf-edge/eve/actions/runs/47470735940)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/104/)

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000209355s (excluding download) waiting for app "103d443e-da2e-4138-9002-e3d04d168aa9" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (4% CPU, plenty of memory/swap headroom), ruling out broker overcommit as a cause here.

**Root cause:** `acl-app-1` is stuck in `RESOLVING_TAG`; live inspection of `edge-dev` shows the zedbox process (pid 2889) holding two TCP connections to the test registry `192.168.170.2:5000` that are `ESTABLISHED` but black-holed — `tx_queue=0x10F` with 10 retransmits each and no progress — while a fresh `curl` to that same registry from the same device succeeds instantly (200 in 2.8ms). This is the exact same signature documented repeatedly in the ledger (first seen 2026-11-23, recurring 2026-11-26, 2026-11-29, 2026-11-30, and again last night 2026-12-04 on this very test `TestLocalNetInstanceACLsWithFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`): a specific TCP connection silently stalls against the registry (an SDN connection-tracking/NAT black hole) while new connections succeed, and pillar's OCI resolve path (`manifestsDescImg`/`remote.Get()`) has no end-to-end timeout, so the app hangs in `RESOLVING_TAG` forever instead of retrying. The broker host is not overcommitted (4% CPU, healthy memory/swap), ruling out host contention. This is a known, long-recurring infrastructure/network issue (not a new product or test-logic bug), ongoing since at least 2026-11-23 and seen on consecutive nights including last night.

## [2026-12-04 -- 0.0.0-16.0-stable-e2e8fca2 (run #99)](https://github.com/lf-edge/eve/actions/runs/47255836038)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/99/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 0.534s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"697ab080-4a97-4253-bab2-3d130665e52e"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1796353769  nanos:149531785}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same self-resolving transient route-convergence race documented repeatedly in the ledger. `gotest.json` shows the test gave up at `03:09:29` (pause-on-failure triggered) after waiting only **0.534s** for NI `697ab080-...` (multi-port-ni) to reach ONLINE, but the harness's own log shows the NI transitioned `ERROR -> ONLINE` just **~11 seconds later** at `03:09:40`. Live inspection of the device right now shows routing table 801 is fully converged — default route via eth3, `10.88.88.0/24` via eth3, plus the eth0/eth2/eth1 connected routes all present — exactly the "resolved moments after timeout" pattern seen before.

This is a **known, recurring issue**: `TestLocalNIWithMultiplePorts` hitting this exact same NI-error-then-self-resolve race was first logged **2026-11-21**, recurred **2026-11-25** and **2026-11-26** (where it gave up after 2.279s and resolved ~8s later), and now recurs again on **2026-12-04** with an even shorter 0.534s grace window before giving up. Root cause remains that this test lacks tolerance for a brief transient `ERROR` state during NI reconciliation on multi-uplink devices (unlike its sibling `TestLocalNI`), not a product/networking bug — the device's actual routing converges correctly within seconds.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000891319s (excluding download) waiting for app "4900cde0-d802-4a8d-9214-a9bf054f6d83" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

A fresh connection to the registry succeeds instantly (200, 6ms), while two existing TCP connections to `192.168.170.2:5000` are stuck `ESTABLISHED` with unacknowledged send-queue data (`tx_queue=0x166`) and an active retransmit timer that has already fired 10 times — the exact black-hole fingerprint.

**Root cause:** This is the identical known/recurring issue logged in the ledger for the night before (2026-12-03, run #94, same test `TestLocalNetInstanceACLsWithFlowLog`, same symptom), and before that on 2026-11-23, 2026-11-26, 2026-11-29, and 2026-11-30 under related suites. A specific TCP connection from the device to the test container registry at `192.168.170.2:5000` silently stalls (data sits unacked in the kernel send queue while the connection stays `ESTABLISHED` and keeps retransmitting) even though the registry itself remains reachable for new connections. Pillar's OCI image-resolve path (`manifestsDescImg`/`remote.Get()`) has no end-to-end timeout, so when its particular connection hits this black hole, the app's image resolve never completes or fails — it just hangs forever, stranding the app in `RESOLVING_TAG` until the test's 5-minute wait expires. This is a pre-existing, previously-documented infrastructure/network issue (likely in the SDN's connection tracking/NAT path), not a new product or test-logic bug, and shares the same root cause as last night's failure of this exact test.

## [2026-12-03 -- 0.0.0-16.0-stable-e2e8fca2 (run #94)](https://github.com/lf-edge/eve/actions/runs/47024186009)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/94/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.001164635s (excluding download) waiting for app "8b680842-c3bd-45dc-8526-7ddc1ad4fc81" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `acl-app-1`'s container image resolve (`lfedge/evetest-ubuntu-ctr:1.0` against `192.168.170.2:5000`) started at `03:32:26.567` (`downloader: Resolve config create` → `manifestsDescImg(...)`) and then produced **zero** further log lines for the rest of the 5-minute run — no success, no error, no retry — leaving both apps on this device (`8b680842...`/acl-app-1 and `be8adcc6...`) stuck in `RESOLVING_TAG` as `countRunningAppsForUUIDs` keeps confirming every 5s. Live inspection shows the exact same fingerprint documented repeatedly before: two TCP connections from the device to `192.168.170.2:5000` are still `ESTABLISHED` with data stuck unacknowledged in the send queue (tx_queue 552B/102B, consistent with the earlier-reported `tx_queue=0x10F`-style black-hole), while a brand-new `curl` to that same registry from the same device succeeds instantly (`200`, 7ms) — so the registry itself is reachable, but these two specific connections are silently dropped on the path. The broker host (`pve-kratos`) is not overcommitted this time (73% memory, load 15 on 96 CPUs), ruling out host contention as the trigger here. This is the **same known, recurring issue** the ledger has already logged multiple times (2026-11-23, 2026-11-26, and again under `TestSwitchNIDeletedWithAppsAttached`/`TestFlowLog` on 2026-11-29 and 2026-11-30) — a TCP black-hole against the test registry combined with pillar's OCI resolve path (`manifestsDescImg`/`remote.Get()`) having no end-to-end timeout, so a single stalled connection hangs the app in `RESOLVING_TAG` forever instead of failing/retrying within a bounded time. Not a new product or test-logic bug.

## [2026-11-30 -- 16.0.4-rc3 (run #79)](https://github.com/lf-edge/eve/actions/runs/46344268419)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/79/)

### TestAppRoutingSuite: failure analysis

#### TestApplicationGateway

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x317d9717f3e0>: 
    unable to reach app "25220d29-2fd4-4455-9204-0de114b6a557" SSH on device "edge-dev": no reachable endpoint among [172.28.2.3:22]
    {
        msg: "unable to reach app \"25220d29-2fd4-4455-9204-0de114b6a557\" SSH on device \"edge-dev\": no reachable endpoint among [172.28.2.3:22]",
        err: <*errors.errorString | 0x317d972247f0>{
            s: "no reachable endpoint among [172.28.2.3:22]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live inspection shows `172.28.2.3:22` (app-client2, on airgap2/`bn4`) is now reachable — both `ping` from dom0 and `nc -zv` from the SDN succeed instantly — so the connectivity exists; the failure was a transient drop in the ~04:33:08–04:33:14 window, not a persistent misconfiguration. Pillar's dnsmasq logs show something unusual on that same `bn4` bridge: app-gw's airgap2-facing vif (`vif2`, MAC `02:16:3e:01:00:02`, static-mapped to `172.28.2.2`) and app-client2's own vif were both re-running full DHCP REQUEST/ACK cycles every ~2–3 seconds instead of the expected ~30-minute renewal interval, and app-gw's vif2 even lost its lease entirely and issued a fresh DHCPDISCOVER at 04:33:19 (just after the test gave up). This pattern — the forwarding gateway's own interface repeatedly re-negotiating/flapping — lines up with the exact cadence of the three failed SSH attempts (each ~3s apart) and is consistent with brief guest network-stack stalls dropping the forwarded SYNs. `evetest broker status` shows the Proxmox host (`farfalle`) is memory-overcommitted (111% of host RAM assigned to running VMs, with ~2.6 GiB of swap in use), a known pattern the ledger has already tied to guest-side stalls/slowness on 2026-11-22/23 and 2026-11-29 — a plausible trigger for the app-gw VM being descheduled/stalled just long enough to drop the airgap2 forwarding path during this narrow window.

This is `TestApplicationGateway`'s first-ever appearance in the failure ledger (no prior entries for this test, `app-gw`, or `airgap1/airgap2`), so it is a new failure signature, not a previously confirmed recurring one — but it fits the same host-overcommit-induced-jitter theme documented for other suites on prior nights rather than looking like a product/test-logic bug.

### TestLPSSuite: failure analysis

#### TestDevLocalInfo

##### Failure

```
Timed out waiting for device "edge-dev" to reboot
```

##### Claude's conclusion

Confirmed — all three prior tests in this suite passed, so this is isolated to `TestDevLocalInfo`'s own device reboot. I have enough evidence now for a root-cause conclusion.

**Root cause:** The device itself is in a self-triggered reboot loop, not a simple slow boot. The console log shows the test's single requested reboot (issued 04:22:24) instead produced three consecutive kernel restarts (`reboot: Restarting system` at uptimes 928s, 1114s, and 261s) before the 5-minute wait expired, and the third of those was immediately preceded by `ERRO cannot start services, rebooting error="waiting for containerd socket: containerd socket did not appear in time"` — i.e. containerd failed to come up and EVE's init force-rebooted the whole device in response. A 4th boot is now in progress but has been stuck for over a minute at the early `onboot 004-pillar-onboot` stage with no further output, and `evetest eve ssh`/`status` still report no reachable IP (device state is now `SUSPECT`), consistent with the same stall recurring. This device/image (`16.0.4-rc3`) very recently picked up commit `69cb4ac4a` ("images: bump linuxkit init, containerd, memlogd, sysctl and getty", merged 2026-11-24 to 16.0-stable), which re-pinned the containerd/init linuxkit packages — a prime suspect for a containerd-socket-startup regression, though I can't confirm causation purely from the console log. This exact failure/signature (`TestDevLocalInfo`, reboot timeout, containerd-socket boot loop) does not appear anywhere in `live-ledger.md`, so it is not a previously known/recurring issue — it's new. No other test in tonight's run failed (TestAppLocalInfo, TestProfile, TestRadioSilence all passed), so this doesn't share a cause with any other failure in this run. The broker host is heavily overcommitted (124% of RAM assigned to running VMs, load avg 19), which could plausibly contribute to slow/flaky container-runtime startup, but the specific containerd-socket error is the more direct, confirmed trigger.

### TestPcibackErrorSuite: failure analysis

#### TestReportWarningsOnly

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

###### Root cause

The device never failed to connect — it just connected too slowly. The console log shows EVE booted and reached login normally by ~04:54, but NIM's `DeviceNetworkStatus` stayed in `DPC_FAIL` (despite all 4 ports having usable DHCP addresses) from at least 04:54 through past 05:01, which blocked `zedclient` from calling `/register` on Adam the whole time (`"tryRegister: networkState DPC_FAIL"` / `"Waiting for usableAddressCount 4 networkState DPC_FAIL and done false"` repeating every few seconds). Adam's `adam-stdout` confirms the device's actual self-register call only succeeded at **05:02:16** — about 30 seconds *after* evetest's onboarding wait already gave up at **05:01:46** (`gotest.json` shows the "Waiting for device to onboard..." poll running continuously from 04:52:01 to 05:01:46). Right now the device UUID (`b7ccd4c0-...`) is live in Adam's DB (info/metrics/newlogs all serve fine), but `/config` returns "config not found" — expected, since evetest's harness gave up before it could push a config to the newly-registered device.

This is a near-miss timing race, not a connectivity/network-topology bug: the suite's earlier subtest (`TestReportMissingDevice`) onboarded its device in ~105s against the same SDN topology (including the suite's intentional "bad DNS" uplink on network3, which only affects one of four ports and isn't the cause here). `evetest broker status` shows the shared Proxmox host at the time of this check is heavily overcommitted — 127% of host RAM assigned to running VMs and 5.7 of 8 GiB swap in use — which plausibly explains why this particular device's DPC verification took ~10x longer than normal, pushing it just past the onboarding deadline. This specific failure signature ("failed to onboard device... context deadline exceeded") does not appear anywhere in `live-ledger.md`, so it is not a previously known/recurring issue — this is new to this run, and looks like host-contention-induced onboarding slowness rather than a product bug.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 10m0.000901777s (excluding download) waiting for app "d6b06399-4da4-4c47-b483-256e045ab4b2" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

The app genuinely never finished `CREATING_VOLUME` within the test's window — it's not stuck or crashed, just slow. Live on the device, `ctr -n eve-user-apps snapshot ls` shows an **active** `extract-595888298-Wwyx` snapshot for the `lfedge/evetest-ubuntu-ctr@sha256:333e5cba92...` image still in progress (container image unpack), and `pillar`'s log confirms `zedmanager` has been reporting `CREATING_VOLUME` for this app continuously since `03:44:44`, still ongoing as of `03:53:xx` — i.e. ~9+ minutes and counting, well past the 10‑minute "reach RUNNING" budget that started counting from state `DELIVERED`. `vmstat`/`uptime` on the device show load average 4.9–6.7 on only 4 vCPUs with 25–33% iowait, and the broker (`farfalle`) is heavily overcommitted (load 8.9 on 40 cores, 102% of host RAM assigned to 13 running VMs) — classic disk/CPU contention slowing the unpack, not a hang.

This is the exact same signature already logged in the ledger for `TestUpgradeSuite` disk‑I/O‑contention flakes on **2026-11-22** (`TestEVEUpgradeKVMtoKVMWithOCIDatastore`, unpack ~7m29s, missed by 17s) and **2026-11-23** (`TestEVEUpgradeKVMtoKVM`, same image, missed by ~53s) — same OCI image, same `CREATING_VOLUME`-stuck-at-timeout pattern, same root cause (slow/contended disk I/O during containerd image unpack eating the fixed 10‑minute RUNNING budget). It does not share a root cause with anything else in this run (no earlier failure in this suite run). This is therefore a **known, recurring environment-performance issue, first logged 2026-11-22, now recurring a third time** (and the slowest instance yet — still not done after 9+ minutes), not a new product defect.

## [2026-11-29 -- 16.0.4-rc3 (run #74)](https://github.com/lf-edge/eve/actions/runs/46218321219)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/74/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNIUplinkFlap

##### Failure

```

Timed out after 300.002s.
The function passed to Eventually failed at /evetest/tests/networking/uplink_flap_test.go:352 with:
Unexpected error:
    <*fmt.wrapError | 0x6ea30ff21a0>: 
    unable to reach app "2eb4e04e-daa3-49ef-8687-523bb6120124" SSH on device "edge-dev": no reachable endpoint among [172.20.21.42:2222]
    {
        msg: "unable to reach app \"2eb4e04e-daa3-49ef-8687-523bb6120124\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.21.42:2222]",
        err: <*errors.errorString | 0x6ea2f249a40>{
            s: "no reachable endpoint among [172.20.21.42:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

The failure happened in Phase 1 of the test (baseline, before any uplink flap was ever exercised) — the test's own app never got network connectivity in the first place. Live evidence:

- The app (`uplink-flap-app`, vif `nbu1x1` on bridge `bn1`) reached EVE's `RUNNING` state cleanly at 04:01:58, and its cloud-init ISO is correctly attached and contains only password/sshd config (no network-config, by design — it relies on the Alpine image's own ifupdown/dhcpcd).
- `dnsmasq`'s log for `bn1` shows **zero** `DHCPDISCOVER`/`DHCPOFFER`/`DHCPACK` traffic for the app's MAC the entire run — only the static reservation entry written by zedrouter, never an actual lease negotiated.
- `ip -s link show nbu1x1` shows only **12 RX packets / 936 bytes** received from the guest over the ~8 minutes since boot — i.e. the guest essentially never sent anything on its interface, consistent with eth0 never being brought up inside the VM.
- The guest's serial console log stops right after the "Welcome to Alpine Linux 3.24" login banner — no further OpenRC/networking output was ever logged for the rest of the run.
- Because the app never got a DHCP-assigned IP, EVE never published one in `ZInfoApp`, and the SSH port-forward to `172.20.21.42:2222` had no live endpoint to reach — exactly the error reported.

A contributing factor worth noting: the broker host is overcommitted (13 VMs running, 102% of host RAM assigned, load avg 5.8–7.6 on 40 cores) and the EVE device itself shows elevated iowait (17–30% in `vmstat`), the same disk-I/O-contention pattern already flagged in the ledger for `TestUpgradeSuite` on 2026-11-22/23 — plausible but unconfirmed as the trigger for a stalled/slow guest boot here.

This test (`TestLocalNIUplinkFlap`) has no prior entries in `live-ledger.md`, so this is not a previously known/recurring issue — it appears to be a new failure (either a guest-boot/networking stall under host contention, or a gap in the test's assumption that this pinned Alpine cloud image always auto-configures eth0 without cloud-init network-config). It does not share a root cause with any other failure in this run (this is the only failure reported).

## [2026-11-27 -- 0.0.0-16.0-stable-3e39d960 (run #64)](https://github.com/lf-edge/eve/actions/runs/45931566491)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/64/)

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000702977s (excluding download) waiting for app "238c21b0-2cb0-42a3-afd2-e6998caf5c44" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: tx_queue `0x10F`, retransmit count `0x0A` (10, close to the 11 seen previously), both connections still ESTABLISHED (st=01) and unacknowledged — the identical TCP black-hole fingerprint to the 2026-11-23 and 2026-11-26 occurrences, while a fresh curl to the same registry from the device succeeds in 5ms.

This is a confirmed recurrence of the known, recurring `TestSwitchNIDeletedWithAppsAttached` registry black-hole flake:

**Root cause:** `app-1`'s OCI tag resolve against the test registry (`192.168.170.2:5000`) started at `03:45:48` and then hung forever in `RESOLVING_TAG` for the full 5-minute test window. Live inspection of the device confirms two TCP connections to `192.168.170.2:5000` still ESTABLISHED with unacknowledged data stuck in the send queue (`tx_queue=0x10F`) and ~10 retransmits each — a TCP black-hole on those specific connections — while a brand-new `curl` to the same registry from the same device succeeds instantly (`200`, 5ms). Because the OCI datastore resolve path has no end-to-end timeout, this single stalled connection hangs resolution indefinitely, leaving the app stuck until the test's 5-minute wait expires. This is the identical signature (same test, same registry, same `tx_queue=0x10F`/~10-11 retransmit fingerprint) the ledger first recorded on **2026-11-23** and which recurred again on **2026-11-26** — so this is a known, recurring environment/network flake against the test registry, not a new product or test-logic bug, now confirmed a third time.

## [2026-11-26 -- 0.0.0-16.0-stable-57a75412 (run #58)](https://github.com/lf-edge/eve/actions/runs/45746054501)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/58/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 2.279s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"4e4c8237-214e-4757-9789-ead7f119595a" networkVersion:"1" instType:2 displayname:"multi-port-ni" activated:true CurrentUplinkIntf:"eth0" ports:"eth0" ports:"eth1" ports:"eth2" ports:"eth3" bridgeNum:1 bridgeName:"bn1" bridgeIPAddr:"10.50.0.1" ipAssignments:{macAddress:"00:16:3e:06:00:01" ipAddress:"10.50.0.1"} networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port" timestamp:{seconds:1795665586 nanos:220969040} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500 ip_routes:{destination_network:"0.0.0.0/0" gateway:"192.168.30.1" port:"eth2"} ip_routes:{destination_network:"0.0.0.0/0" gateway:"172.22.10.1" port:"eth0"} ip_routes:{destination_network:"172.22.10.0/24" port:"eth0"} ip_routes:{destination_network:"192.168.30.0/24" port:"eth2"}
```

##### Claude's conclusion

Live evidence confirms table 801 now fully converged (0.0.0.0/0 via eth3/10.40.40.1, 10.88.88.0/24 via eth3, 172.22.10.0/24 and 192.168.30.0/24 connected routes), matching the "resolved moments after timeout" pattern from the ledger.

**Root cause:** This is the same known, recurring transient NI route-convergence race documented in the ledger since **2026-11-21** and recurring on **2026-11-25** and now again on **2026-11-26**. `gotest.json` shows the test gave up after only 2.279s (03:59:44–03:59:46), and the network instance transitioned `ERROR -> ONLINE` at 03:59:54 — just ~8 seconds later — confirmed live by `ip route show table all` now holding all expected static/connected routes (default via eth3, 10.88.88.0/24 via eth3, plus the eth0/eth2 connected routes) in table 801. As previously diagnosed, `TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go`) lacks the same tolerance for a brief transient `ERROR` state during NI reconciliation that its sibling `TestLocalNI` has, making it prone to this exact race on devices with multiple uplink ports. No other failures occurred earlier in this run to share a root cause with — this is purely the test's known sensitivity to a short self-resolving NIM/zedrouter convergence blip, now having recurred three nights running.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.001107964s (excluding download) waiting for app "2d025cfb-95bc-40af-bef6-678660ded973" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: a fresh curl from the device to the registry succeeds instantly, while the two stuck resolve connections remain ESTABLISHED with unacked data and 11 retransmits each (identical `tx_queue=0x10F`/retransmit count to the earlier occurrence) — a TCP black-hole on that specific connection, not a registry or app problem.

**Root cause:** `app-1`'s OCI tag resolve against the registry (`192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.2`) started at `04:39:50.868` and then produced zero further log lines for the rest of the test; live inspection now shows the device's two resolve-related TCP connections to the registry still ESTABLISHED with data stuck unacknowledged in the send queue (`tx_queue=0x10F`, 11 retransmits each) — an on-path black-holed connection — while a brand-new `curl` to the same registry from the same device succeeds immediately. Because the OCI datastore resolve path sets no end-to-end timeout (only TCP-handshake/TLS timeouts), a single stalled connection hangs the resolve forever with no retry, leaving the app permanently stuck in `RESOLVING_TAG` until the test's 5-minute wait expires. This is a **known, recurring issue**: the ledger records the identical signature — same test (`TestSwitchNIDeletedWithAppsAttached`/`TestSwitchNetworkInstanceSuite`), same registry, same stuck-`RESOLVING_TAG` pattern with ESTABLISHED-but-black-holed connections, even the same `tx_queue=0x10F`/11-retransmit numbers — first observed on **2026-11-23** (run #43), alongside a sibling occurrence that same night in `TestFlowLog`. No other failure earlier in this run shares this cause, and it's purely an environment/network black-hole flake against the test registry, not a product or test-logic bug.

## [2026-11-25 -- 0.0.0-16.0-stable-be6386de (run #53)](https://github.com/lf-edge/eve/actions/runs/45536857253)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/53/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 0.694s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"3fbd9c67-45de-4e23-abbd-6bdaf55e561c"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795578667  nanos:420941029}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

This confirms the routes did properly converge (table 801 for the NI now has all the static/connected routes it needed). This matches the known race exactly.

**Root cause:** This is a transient NI route-convergence race, not a real product bug, and it is a **known, recurring issue** — the identical failure signature (same test, same `multi-port-ni` display name, same "internet"/"httpserver" static-route "not matching any port" errors, same eth0/eth2 default-route ports) first appeared in the ledger on **2026-11-21** and is now recurring on **2026-11-25**. Live evidence: the harness paused at 03:51:07 after giving up after only 0.694s, but `gotest.json` shows the NI transitioned `ERROR -> ONLINE` at 03:51:17 (just ~10s later), and live `evetest eve ssh "ip route show table all"` now confirms table 801 holds all the expected static and connected routes (0.0.0.0/0 via eth0/eth2, 10.88.88.0/24, 172.22.10.0/24, 192.168.30.0/24) — i.e. the NI fully converged moments after the test aborted. As noted in the 2026-11-21 ledger entry, `TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go`) uses `.StopIf(niHasError)` on its NI-online wait without the same tolerance for transient `ERROR` states that the sibling `TestLocalNI` wait deliberately uses, making it susceptible to this exact race. This failure is unrelated to the other paused-at-start-of-run suite context (no other failure earlier in this run to share a cause with); it's purely this test's known sensitivity to a brief, self-resolving NIM/zedrouter convergence blip.

### TestDatastoreSuite: failure analysis

#### TestDownloadBurstWithDeadMgmtPorts

##### Failure

```

Timed out after 300.000s.
the downloader did not report a transport with 1 worker(s) after the reboot, so the downloader.transport.handlers property did not take effect
Expected
    <[]evetest.LogMsg | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

That's enough evidence already; I have a solid root cause without needing git history.

###### Root cause

The `downloader.transport.handlers=1` config change **did** take effect correctly: live SSH into the device confirms `ConfigItemValueMap` has `downloader.transport.handlers` = 1, and the post-reboot pillar process (pid 2882) logged `"zedUpload transport handlers: 1 (also the depth of its request queue)"` at `03:43:59.129`, just 1 second after the reboot completed (`REBOOTING -> ONLINE` at 03:43:58) — well inside the test's 5-minute `Eventually` window (03:43:58–03:48:58, derived from `RequestReboot(true)` blocking until the device came back online).

The actual bug is in the controller-side log pipeline, not the device: inspecting Adam's per-device log store directly (`adam-db/device/<uuid>/logs/`) shows that log batch containing this exact message wasn't written until the file timestamped `03:50:15` — over 6 minutes after the device logged it, and about 1m17s *after* the test's `Eventually` had already given up at 03:48:58. The device continuously POSTed `/newlogs` to Adam every few seconds throughout the whole window (confirmed in `adam-stdout`), so the log line was present on the wire, but reached Adam's queryable store too late — likely because the reboot generates a large burst of debug-level logs from many concurrent pillar agents (nim, watcher, zedagent, etc.), and the newlog pipeline uploads/ingests in order, so this particular line got queued behind that backlog and missed the test's timeout window purely due to upload/processing latency, not any functional defect in `downloader.transport.handlers`.

This is a brand-new failure signature — no prior entries for `TestDownloadBurstWithDeadMgmtPorts` or this newlog-delay pattern exist in the ledger — and it doesn't share a root cause with other failures in this run (e.g., the unrelated `TestBootstrapSuite`/Proxmox VM-creation entry from the previous night). Likely fix direction: increase the test's timeout/polling window for this specific check, or have it query the device directly rather than relying on controller log propagation, to absorb post-reboot log-upload backlog latency.

## [2026-11-24 -- 0.0.0-16.0-stable-be6386de (run #48)](https://github.com/lf-edge/eve/actions/runs/45316371575)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/48/)

### TestBootstrapSuite: failure analysis

#### TestBootstrapWithStaticIP

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: failed waiting for VM 112 creation: timed out after 5m0s waiting for Proxmox task UPID:farfalle:002CB3A4:85262CC3:6B050654:qmcreate:112:root@pam:
```

##### Claude's conclusion

No prior ledger entries mention Proxmox VM-creation timeouts, qmcreate/qmdestroy, or TestBootstrapSuite failures. This is a new failure signature not previously logged.

###### Root cause

The live Proxmox broker log is unambiguous: the task `UPID:farfalle:002CB3A4:...:qmcreate:112:...` (creating VM 112, the SDN emulator VM for this test) never completed within the 5-minute wait, and the subsequent cleanup attempts to destroy that same VM 112 failed three times in a row with `can't lock file '/var/lock/qemu-server/lock-112.conf' - got timeout` — meaning the original `qmcreate` task was *still holding the VM's config lock* on the Proxmox host (`farfalle`) well after evetest gave up waiting on it, and `qmdestroy` couldn't even start because of that held lock. The broker eventually gave up and "leaked" VM 112 rather than removing it. This points to a stuck/overloaded Proxmox host-side VM-creation operation (e.g. slow/contended storage during qcow2 allocation) rather than any EVE/pillar or SDN-emulator defect — note the EVE device's own VM (105) was created successfully moments earlier (03:36:49), so it's specifically VM 112's create task that hung. Because setup never got far enough to bring up the SDN device, no EVE device or SDN client was ever created (`evetest status`/`eve collect-info`/`sdn status` all confirm "no devices"), so there's no pillar/EVE-side log evidence to inspect — this is purely a broker/Proxmox provisioning failure, isolated to this one test (no other failure earlier in this run to share a cause with). I checked `live-ledger.md`'s prior three nightly entries (2026-11-21, 2026-11-22, 2026-11-23) and found no previous occurrence of `TestBootstrapSuite` failures, VM-creation timeouts, or `qmcreate`/lock-file errors, so this is a new issue, not a previously known/recurring one — though it's thematically similar to last night's separately-logged Proxmox VM-deletion-timeout/orphan issue (`sdn-6b66f6e9` VM 107), suggesting the Proxmox host (`farfalle`) may have a broader pattern of slow/stuck VM lifecycle operations under load, even though the exact signature differs (creation hang vs. deletion hang).
#### TestBootstrapWithManualProxyConfig

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 110 creation: task failed on Proxmox: unable to create VM 110 - cannot import from 'local:import/ev-170-eve-db33565d-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002CDA71:85278812:6B0509CD:qmcreate:110:root@pam:)
```

##### Claude's conclusion

This has enough evidence. The pattern is clear: both this run's failures trace to Proxmox host `farfalle` lock contention, now also showing deletion failures (VM 115 at 03:50) right before the VM 110 creation failure.

###### Root cause

Live `evetest status` and `gotest.json` confirm VM 110 (the EVE device's VM) failed to be created because the Proxmox task couldn't acquire the storage-pool lock `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` on host `farfalle`, retried twice (03:51:19, 03:51:36) and still timed out at 03:51:53. Notably, just minutes earlier in this same test's own teardown, the SDN VM 115's deletion hit an analogous lock timeout (`can't lock file '/var/lock/qemu-server/lock-115.conf'`, 03:50:34–03:50:49) — i.e. the host was already failing to release Proxmox locks before this VM-creation attempt was even made. This is the same underlying root cause already diagnosed earlier in this run for `TestBootstrapWithStaticIP` (VM 112 creation/deletion stuck on `lock-112.conf`), just manifesting against a different lock (the ZFS storage-pool lock this time instead of a per-VM config lock) — both point to the Proxmox host `farfalle` being unable to serialize/release its internal locks under load during VM create/destroy operations. This signature (Proxmox lock-timeout on `farfalle` during qmcreate/qmdestroy) does not appear in any of the three prior nightly ledger entries (2026-11-21, 2026-11-22, 2026-11-23), so while it shares a root cause with tonight's earlier `TestBootstrapWithStaticIP` failure, it is not yet a ledger-documented recurring issue — tonight looks like the start of a broader pattern of `farfalle` lock contention across both VM-level and storage-level locks.
#### TestBootstrapWithManualProxyConfigUsingOverrideJSON

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 110 creation: task failed on Proxmox: unable to create VM 110 - cannot import from 'local:import/ev-171-eve-db33565d-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002CDD6A:8527ACD8:6B050A2B:qmcreate:110:root@pam:)
```

##### Claude's conclusion

No EVE device was ever created (setup failed before device registration), so there's nothing further to inspect on-device; the evidence is fully contained in the broker/Proxmox failure message itself, which I've confirmed live via `evetest status`.

###### Root cause

This test's setup failed identically to `TestBootstrapWithManualProxyConfig` earlier in this very run: VM 110 creation failed because the Proxmox task couldn't acquire `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` on host `farfalle` and timed out, blocking the qcow2 import from completing. This is the same underlying Proxmox host-side storage-pool lock contention already diagnosed for `TestBootstrapWithManualProxyConfig` in this run (same lock file, same VM slot/number 110, same host), so it shares that root cause rather than being a new/independent bug. It also fits the broader pattern already noted for `TestBootstrapWithStaticIP` earlier tonight (VM 112 stuck on a per-VM config lock), suggesting host `farfalle` is under sustained lock contention across multiple Proxmox lifecycle operations (both VM-config locks and the ZFS storage-pool lock) this run. Per `live-ledger.md`, this signature (Proxmox lock-timeout on `farfalle` during `qmcreate`/`qmdestroy`) does not appear in the three prior nightly runs (2026-11-21, 2026-11-22, 2026-11-23), so this is not yet a ledger-documented recurring issue — it's the third occurrence of the same `farfalle` lock-contention problem within tonight's run alone, strongly suggesting an infrastructure-level issue on the Proxmox host rather than anything in the EVE/pillar codebase.
#### TestBootstrapWithMgmtVLANUsingOverrideJSON

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 107 creation: timed out after 5m0s waiting for Proxmox task UPID:farfalle:002D40B4:852B1C01:6B0512F5:qmcreate:107:root@pam:
```

##### Claude's conclusion

This has sufficient evidence confirming the pattern.

**Root cause:** This is the same Proxmox host (`farfalle`) lock-contention issue already diagnosed three times earlier in this run. The broker log shows the `qmcreate:107` task (EVE device VM) starting at 04:33:12 and never completing within the 5-minute wait; the teardown that followed to clean up the failed VM 107 also hit a held lock (`can't lock file '/var/lock/qemu-server/lock-107.conf' - got timeout`, retried once before succeeding at 04:38:11) — identical in shape to the earlier `TestBootstrapWithStaticIP` (VM 112) and `TestBootstrapWithManualProxyConfig`/`TestBootstrapWithManualProxyConfigUsingOverrideJSON` (VM 110) failures recorded in `live-investigation.md`. No EVE device or SDN client was ever created, so there's no pillar/EVE-side evidence to add — this is purely a `farfalle` host-side VM lifecycle stall, now the fourth occurrence in this single run. Per `live-ledger.md` (checked for `qmcreate`/`qmdestroy`/lock/Proxmox-task/farfalle keywords across all prior nightly entries), this exact signature has never appeared before tonight, so it is not a previously known/recurring issue — it looks like tonight is the first night the `farfalle` Proxmox host has shown this sustained lock-contention pattern across VM create/destroy operations.

### TestSecuritySuite: failure analysis

#### TestVComContainer

##### Failure

```

vComLink check as uid 65534 failed:  
Unexpected error:
    <*fmt.wrapError | 0x2240c79e16e0>: 
    failed to execute script over SSH for app e2365ce9-2c7d-4990-9ef3-da587ecb551d: Process exited with status 120 (stderr: )
    {
        msg: "failed to execute script over SSH for app e2365ce9-2c7d-4990-9ef3-da587ecb551d: Process exited with status 120 (stderr: )",
        err: <*ssh.ExitError | 0x2240c7932140>{
            Waitmsg: {status: 120, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause analysis

The failing assertion is in the brand-new `TestVComContainer` (added by commit `551e9ff05`, its first-ever nightly run) at `evetest/tests/security/vcom_container_test.go:135-138`: the *first* loop iteration ("as root") succeeded, but the *second* iteration — running `setpriv --reuid 65534 --regid 65534 --clear-groups python3 /tmp/vcomcheck.py` inside the Ubuntu container app over SSH — came back as a clean, non-signal SSH `exit-status` of **120**, with **zero** stdout and **zero** stderr. Live `evetest eve app-info` confirms the app (`vcom-test-ctr`) is healthy and `RUNNING`, and `evetest eve logs` shows **no vcomlink, qemu/vsock, OOM, or any other error/warn activity whatsoever** on the EVE host during the exact failure window (05:09:07–05:10:10) — the host side is clean. Since the SSH client library only returns a concrete `*ssh.ExitError{status: 120}` (not `ExitMissingError`/`exit-signal`) when the remote shell genuinely reports that exit code, this was a real, silent, non-crashing exit from inside the guest — not a client-side timeout artifact, not a product/host-level issue, and not something I could reproduce because directly SSH-ing into the app container is blocked by this environment's tool permissions.

This is the first and only failure in this run's `gotest.json` (no earlier failure to share a root cause with), and `live-ledger.md` has no prior entry mentioning `TestVComContainer`, `vComLink`, or this exit-code-120 signature — this is not a known/recurring issue, it's new. Given the test is new and this is specifically the uid/gid-drop + vsock code path (not exercised by the sibling `TestVCom`, which only runs as root in a VM), the most likely explanation is a test/environment incompatibility in the privilege-drop step (`setpriv` or AF_VSOCK access as the unprivileged uid 65534 inside this container image) rather than an EVE product defect — but I can't confirm the exact mechanism behind exit code 120 without being able to shell into the running container directly, which this session's tooling doesn't permit.

## [2026-11-23 -- 0.0.0-16.0-stable-f3142331 (run #43)](https://github.com/lf-edge/eve/actions/runs/45103341150)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/43/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```
timed out after 5m0.000188989s (excluding download) waiting for app "9cbac602-6303-451f-ac7e-d957282c9ad7" (passthrough-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection shows the test actually succeeded shortly after the harness gave up: `evetest eve app-info` now reports `passthrough-app` in state `RUNNING`, and the on-device `VolumeStatus` JSON shows the volume's `CreateTime` was `2026-11-23T03:16:13` — about 53 seconds **after** the 5-minute `WaitUntilAppIsRunning` deadline (which fired at 03:15:20, with the volume having been requested back at ~03:10:06-03:10:10). So this is not a stuck/deadlocked volume worker (there was real recent concern about that class of bug — see commit `ae49853d7` "volumemgr,baseosmgr: don't drop work refused by a full pool" — but that fix is already present on this branch and the worker did complete, just slowly) — it's a plain timing near-miss.

The device is under heavy resource contention: `uptime`/`vmstat` show load average ~5.2-6.0 against `nproc`=1 visible core, with 42-45% iowait, and I caught the qemu-system-x86_64 process for this very app only spawning at 03:16 (after the test had already timed out and paused). This matches the environment-driven "slow volume/content-tree creation narrowly misses the test timeout" pattern already logged in the ledger for 2026-11-22's `TestUpgradeSuite/TestEVEUpgradeKVMtoKVMWithOCIDatastore` (there it was content-tree unpack taking ~7m29s against a 10m budget with the app reaching RUNNING just 17s after timeout; here it's volume creation taking ~6m against a 5m budget, finishing ~53s late). Both runs show the same signature of CPU/I/O-starved infrastructure causing legitimate-but-slow EVE operations to blow past test timeouts, rather than any product defect. I found no earlier ledger entry specifically for `TestAppNICsSuite`/`TestNetworkAdapterPassthrough`, so this specific test hasn't failed this way before, but it shares the same underlying root cause (host-level resource contention) as the prior day's `TestUpgradeSuite` flake.

### TestControllerFaultsSuite: failure analysis

#### TestInfoRetriedAfterServerError

##### Failure

```
timed out after 5m0.007577586s (excluding download) waiting for app "06ac57a8-349a-4807-bf55-f8bdb540fda3" (reported-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

###### Root cause

The test failed in Phase 1 — a plain deploy-and-wait with no controller fault armed yet — because `zedrouter` went completely silent for ~3m36s on this freshly-booted device. Logs show `zedrouter` producing routine activity every few seconds up to `03:12:26.648` (right after it created the pending `AppNetworkStatus` for `reported-app`, `PendingAdd:true`), then **zero** log lines of any kind from `zedrouter` until `03:16:02` — no periodic ticks, no error, no warning, no external command invocation (`Calling command iptables…` only starts at `03:16:13`). Meanwhile `domainmgr` kept its own 5s metrics-collection cadence running throughout that same window, so this wasn't a VM-wide freeze (no kernel soft-lockup/RCU-stall messages either) — it was `zedrouter`'s own goroutine/event loop that stalled. Once it woke up at `03:16:02`, it rapidly ran the NI reconciler, applied the bridge/iptables/DHCP config, which let `zedmanager` finally call `MaybeAddDomainConfig`/`doActivate` at `03:16:16`, and the domain booted to RUNNING by `03:16:31` — about 3 minutes after the test's 5-minute `WaitUntilAppIsRunning` had already timed out (`03:15:13`), with the app stuck reporting `INSTALLED` the whole time. The live device now shows the app at `RUNNING` (`bootTime 03:16:21`), confirming it was a timing/deadline miss rather than a hung or broken app.

This is unrelated to the controller-fault logic the test actually exercises (that only arms in Phase 2, well after this failure point), so it does not share a root cause with the controller-fault-injection mechanism itself; it also doesn't match the earlier ledger entry about slow OCI-image unpacking (that was a disk-I/O/iowait bottleneck in `volumemgr`, whereas here the volume/image steps finished quickly and the stall was entirely inside `zedrouter`). I checked `live-ledger.md` and found no prior entry for `TestControllerFaultsSuite`/`TestInfoRetriedAfterServerError`, so this is a new, not-previously-recorded issue, not a known recurring flake. I can't pin down *why* `zedrouter` stalled (no error/lock/command evidence survives in the logs) — only that it did, during early-boot CPU/scheduling contention on this VM.

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This confirms no SDN client is currently set up (setup failed before devices were created), consistent with `evetest status` showing "No EVE devices found."

**Root cause:** This is a broker/Proxmox provisioner bug, not a product or test-logic issue. Comparing teardown cycles in `gotest.json`: after `TestPortFailover` (03:29:18) and `TestDHCPIPv4Only`'s successor (03:21:57), teardown logged removal of *both* `Removed Proxmox VM 106 for device "eve-...-edge-dev"` and `Removed Proxmox VM 107 for device "sdn-6b66f6e9"`. But after `TestNetworkConfigFallback` (teardown started 03:41:40), only the eve-device VM 106 removal was logged — the SDN VM 107 removal message never appeared, silently leaving the Proxmox VM `sdn-6b66f6e9` registered. When `TestIntermittentConnectivity`'s setup then tried to provision a fresh SDN device under the same deterministic name (`sdn-<client_id>`), it hit `device "sdn-6b66f6e9" already exists` at 03:44:38, failing setup. This does not share a root cause with any other failure in this run (the suite's earlier tests passed), and there is no prior entry in `live-ledger.md` for this suite/failure signature, so this is a newly-observed issue, not a known recurring one.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

###### Root cause

This is the **same root cause as the already-investigated `TestIntermittentConnectivity` failure** in this run, now cascading forward to a second test. The smoking gun is in `gotest.json`: at 03:42:47 during `TestIntermittentConnectivity`'s failed-setup teardown, the broker logged `Attempt 1/3: failed to destroy device "sdn-6b66f6e9" (will retry): failed to remove VM 107 for device "sdn-6b66f6e9": failed waiting for VM 107 deletion: context deadline exceeded` — the Proxmox SDN VM 107 never actually got removed despite the broker reporting "Removed Proxmox VM 107" messages look like they succeed elsewhere. Since every test in this suite reuses the same deterministic device ID (`6b66f6e9`), each subsequent test's setup tries to re-provision an SDN device named `sdn-6b66f6e9`, hits the same stuck/orphaned Proxmox VM 107, and fails identically: `TestMgmtTrafficRoutedViaApp` failed at 03:46:18 with the exact same `device "sdn-6b66f6e9" already exists` error, and its own failed-setup teardown again only removed VM 106 (the eve-device) — not VM 107 — perpetuating the orphan for the next test. `evetest status` currently shows "No EVE devices found," consistent with setup failing before device registration.

This is not in `live-ledger.md` under either prior nightly entry (2026-11-21 run #33 or 2026-11-22 run #38), so it is not a previously known/recurring issue by that record — it's a new-this-run Proxmox provisioner bug (VM deletion timing out and leaving a stale VM registered under a name the harness can't reuse) that is now failing every subsequent test in the suite until the orphaned VM 107 is cleaned up.
#### TestDeviceIPv6Connectivity

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This is the exact same cascading failure already diagnosed in this run: this test's teardown (lines 561-564) again only logged removal of Proxmox VM 106 (the eve-device) and never logged a "Removed Proxmox VM 107" / SDN-VM-deletion message, leaving the orphaned SDN VM registered under the deterministic name `sdn-6b66f6e9`. `evetest status` confirms "No EVE devices found" — setup is failing before any device is created, consistent with the stuck orphan. This is the identical failure signature (`device "sdn-6b66f6e9" already exists`) already investigated for both `TestIntermittentConnectivity` and `TestMgmtTrafficRoutedViaApp` earlier in this same run, which traced it to a Proxmox VM 107 deletion that timed out (`context deadline exceeded`) during `TestIntermittentConnectivity`'s failed teardown — so this is a third consecutive test failing from that same stuck/orphaned Proxmox SDN VM, not a new bug. Per `live-ledger.md`, this exact failure signature does not appear in the 2026-11-21 or 2026-11-22 nightly entries, so it's not a previously known/recurring issue — it's new to this run (2026-11-23) and will keep cascading to every remaining test in the suite until the orphaned VM 107 is manually cleaned up out-of-band.
#### TestDeviceNTPConfig

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This is the identical cascading failure already diagnosed three times earlier in this same run (`TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`, `TestDeviceIPv6Connectivity`): setup for this 4th consecutive test again hit `device "sdn-6b66f6e9" already exists`, and the live `gotest.json` shows the identical pattern — teardown at 03:48:08 only logs `Removed Proxmox VM 110 for device "eve-6b66f6e9-edge-dev"` (the EVE device), with no corresponding "Removed Proxmox VM ... sdn-6b66f6e9" message, so the orphaned SDN VM (originally stuck mid-deletion with `context deadline exceeded` back during `TestIntermittentConnectivity`'s teardown) remains registered and keeps blocking every subsequent test that tries to reprovision under the same deterministic `client_id` (`6b66f6e9`). `evetest status` confirms "No EVE devices found," matching the pattern of setup failing before any device registration. This is not a new bug — it's the same Proxmox SDN-VM-deletion-timeout orphan already identified earlier in this run, and per `live-ledger.md` it has no prior occurrence in the 2026-11-21 or 2026-11-22 nightly entries, so it remains new to this run rather than a previously known recurring issue (though it will keep cascading to every remaining test in this suite until the orphaned VM is cleaned up out-of-band).
#### TestActiveBackupBond

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This confirms the same pattern exactly as the prior failures in this run — teardown only removed Proxmox VM 110 (the eve-device), with no corresponding "Removed Proxmox VM ... sdn-6b66f6e9" line, leaving the orphaned SDN VM 107 registered under the deterministic name.

**Root cause:** This is the identical cascading failure already diagnosed four times earlier in this same run (`TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`, `TestDeviceIPv6Connectivity`, `TestDeviceNTPConfig`). `gotest.json` at 03:49:18-19 shows `TestActiveBackupBond`'s setup hitting `device "sdn-6b66f6e9" already exists`, and its own failed-setup teardown again logs only `Removed Proxmox VM 110 for device "eve-6b66f6e9-edge-dev"` — no "Removed Proxmox VM ... sdn-6b66f6e9" message — perpetuating the orphaned SDN VM 107 that originated from the `context deadline exceeded` VM-deletion timeout during `TestIntermittentConnectivity`'s teardown. `evetest status` confirms "No EVE devices found," consistent with setup failing before registration. This is the fifth consecutive test in this run to fail from the same stuck/orphaned Proxmox SDN VM, not a distinct bug. Per `live-ledger.md`, this signature doesn't appear in the 2026-11-21 or 2026-11-22 entries, so it remains new to this run (2026-11-23), not a previously known recurring issue — but it will keep cascading until the orphaned VM is cleaned up out-of-band.
#### TestLACPBond

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This is the sixth consecutive test in this run (`TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`, `TestDeviceIPv6Connectivity`, `TestDeviceNTPConfig`, `TestActiveBackupBond`, now `TestLACPBond`) to hit the identical `device "sdn-6b66f6e9" already exists` error, confirmed by the same `evetest status` → "No EVE devices found" pattern (setup failing before device creation).

**Root cause:** This shares the exact same root cause already diagnosed earlier in this run — the orphaned Proxmox SDN VM 107 (`sdn-6b66f6e9`) that was left registered when its deletion timed out (`context deadline exceeded`) during `TestIntermittentConnectivity`'s failed-setup teardown back at 03:42:47. Because every test in this suite reuses the same deterministic `client_id` (`6b66f6e9`), each subsequent test's setup tries to re-provision an SDN device under that same name and fails identically against the stuck VM, perpetuating the orphan (each failed-setup teardown only removes the eve-device VM, never the stuck SDN VM). This is not a distinct bug — it's the same cascading failure that has now claimed six tests in this run. Per `live-ledger.md`, this signature doesn't appear in the 2026-11-21 or 2026-11-22 entries, so it remains new to this run (2026-11-23) rather than a previously known recurring issue, but it will keep cascading to every remaining test in the suite until the orphaned Proxmox VM 107 is cleaned up out-of-band.
#### TestVLANSubinterfaces

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This is the identical, now seventh-consecutive failure of the exact same signature in this run: `device "sdn-6b66f6e9" already exists`, confirmed live by `evetest status` showing "No EVE devices found" (setup failing before any device registration), matching the pattern of every prior failure recorded in `live-investigation.md` for this run (`TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`, `TestDeviceIPv6Connectivity`, `TestDeviceNTPConfig`, `TestActiveBackupBond`, `TestLACPBond`, now `TestVLANSubinterfaces`).

**Root cause:** This shares the exact same root cause already diagnosed earlier in this run — the orphaned Proxmox SDN VM 107 (`sdn-6b66f6e9`) left registered after its deletion timed out (`context deadline exceeded`) during `TestIntermittentConnectivity`'s failed-setup teardown. Because every test in this suite reuses the same deterministic `client_id` (`6b66f6e9`), each subsequent test's setup attempts to re-provision an SDN device under that same name and immediately collides with the stuck VM; each failed-setup teardown only removes the eve-device VM, never the orphaned SDN VM, so the cascade perpetuates itself. This is not a new or distinct bug — it's the same cascading Proxmox provisioner failure that has now claimed seven consecutive tests in this run. Per `live-ledger.md`, this signature does not appear in the 2026-11-21 or 2026-11-22 nightly entries, so it remains new to this run (2026-11-23) rather than a previously known recurring issue, and it will keep failing every remaining test in the suite until the orphaned Proxmox VM 107 is cleaned up out-of-band.
#### TestVLANSubinterfacesOnTopOfLAGs

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: device "sdn-6b66f6e9" already exists
```

##### Claude's conclusion

This is the identical `device "sdn-6b66f6e9" already exists` signature confirmed live by `evetest status` → "No EVE devices found" (setup failing before device registration), the same pattern as all eight prior failures recorded in `live-investigation.md` for this run.

**Root cause:** This shares the exact same root cause already diagnosed repeatedly in this run — the orphaned Proxmox SDN VM 107 (`sdn-6b66f6e9`) left registered after its deletion timed out (`context deadline exceeded`) during `TestIntermittentConnectivity`'s failed-setup teardown at 03:42:47. Since every test in this suite reuses the same deterministic `client_id` (`6b66f6e9`), each subsequent test's setup collides with the stuck orphaned VM and fails identically, and each failed-setup teardown only removes the eve-device VM, never the orphaned SDN VM, perpetuating the cascade. This is now the ninth consecutive test in this run to fail from this same stuck/orphaned Proxmox SDN VM — not a new or distinct bug. Per `live-ledger.md`, this signature doesn't appear in the 2026-11-21 or 2026-11-22 nightly entries, so it remains new to this run (2026-11-23) rather than a previously known recurring issue, and will keep cascading to any remaining tests until the orphaned Proxmox VM 107 is cleaned up out-of-band.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000938177s (excluding download) waiting for app "82060888-8af9-4cd3-9e61-47d833d9a230" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`TestFlowLog`'s app (`flowlog-test-app`) got permanently stuck in `RESOLVING_TAG` state (confirmed live via `AppInstanceStatus`/`ContentTreeStatus` on the device, `State:101`), because its container image reference `lfedge/evetest-ubuntu-ctr:1.0` needs an OCI tag→digest resolution against the registry/broker at `192.168.170.2:5000`. Device logs show the resolve call (`downloader.resolveTagsToHash` → `ociutil.manifestsDescImg`) started at `03:32:16.005` and then produced **zero** further resolve-related log lines for the rest of the run — no error, no retry, no completion — consistent with `objectMetadata()` in `pkg/pillar/cmd/downloader/download.go` using a bare `context.WithCancel(context.Background())` with no deadline, so a hung registry response blocks the resolve goroutine indefinitely instead of failing within a bounded time.

Probing the registry live confirms it's in a broken state: `/v2/lfedge/evetest-ubuntu-ctr/tags/list` and `/v2/library/busybox/tags/list` both return their tag lists fine, but a manifest `GET` for *any* tag of *either* repo (`evetest-ubuntu-ctr:1.0/1.1/1.2/1.3`, `busybox:latest`) returns `404 Not Found` — i.e. the registry's tag index is populated but its manifest storage is not serving anything, an infra-side (evetest-broker/registry mirror) problem, not an SDN issue (`evetest sdn status` reports no config errors).

This does not share a root cause with the other tests in this suite run — `TestLocalNI`, `TestNIReplace`, `TestMoveAppBetweenNIs`, and `TestLimitedIPSpace` all passed earlier in the same run. It's also not a known/recurring issue per `live-ledger.md`: the ledger has no prior entries mentioning `TestFlowLog`, `RESOLVING_TAG`, or registry/manifest problems (its only two entries, 2026-11-21 and 2026-11-22, cover unrelated NI-route-race, SSH-timing, and OCI-unpack-slowness flakes). The combination — a broken registry manifest store plus pillar's missing timeout on the resolve path — is the likely cause; no PR diff was provided for this investigation.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000531968s (excluding download) waiting for app "c331cb8f-d2e8-474f-824d-26bdfc7a8999" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause analysis

The test's own apps (`app-1`, `app-2`) never got past `RESOLVING_TAG` for the entire 5-minute test. Device logs show the downloader's resolve goroutines started two OCI registry lookups (`192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.2`) at `04:50:14.475`/`.481` (`manifestsDescImg(...) getting image ref ...`), and then **nothing more was ever logged for either request** — no success, no error, no retry — for the rest of the run (confirmed again live: `evetest eve app-info` still shows both apps stuck in `RESOLVING_TAG` an hour later).

Live inspection of the device confirms this isn't an app-level hang but a network-level one: `/proc/<zedbox-pid>/net/tcp` shows **two TCP connections to 192.168.170.2:5000 still ESTABLISHED with unacknowledged outbound data sitting in the send queue (`tx_queue=0x10F`) and 11 retransmits each**, i.e. the registry-bound packets are going unanswered (a TCP black-hole), while a fresh `curl` to the same registry from the same device succeeds instantly. Because `eve-libs/zedUpload`'s OCI datastore path sets no end-to-end HTTP timeout on `remote.Get()` (only TCP-handshake/TLS timeouts), a stalled-but-still-established connection blocks the resolve forever with no retry/backoff ever kicking in — matching the observed permanent `RESOLVING_TAG`.

This occurred during the test's initial app deployment (image resolve for both apps on the freshly created switch NI), before the "delete NI with apps attached" step was ever reached, so it looks like an environment/network flake unrelated to the NI-deletion logic under test, though it coincided closely with NIM applying ACL/flowlog mangle-table iptables rules on the device's mgmt interface a few hundred ms later — a plausible but unconfirmed trigger for the black hole. I found no unrelated earlier failure in this run to share a root cause with, and `live-ledger.md` has no prior entry for `TestSwitchNetworkInstanceSuite`/`TestSwitchNIDeletedWithAppsAttached`, so this is not a previously known/recurring issue — it's a new occurrence.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.000788155s (excluding download) waiting for app "0c307c25-fe33-40f6-a0d0-3ab74c66eea8" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Still CREATING_VOLUME live. This gives a clear, consistent picture.

**Root cause:** Slow/contended disk I/O during container image unpack, same as the prior night's flake. Live device logs show `volumemgr` kicked off `CreateVolume`/`UnpackClientImage` for the same 56.7MB OCI image (`lfedge/evetest-ubuntu-ctr@sha256:333e5cba92...`) at 04:09:48, and as of now (04:18+, ~9 minutes later) it still hasn't logged completion — `app-info` still shows `CREATING_VOLUME` live. `vmstat`/`uptime` on the device confirm heavy disk contention: load average 4.0–5.4 on a 4-vCPU VM with ~37–40% iowait, nearly identical to the 2026-11-22 (run #38) `TestEVEUpgradeKVMtoKVMWithOCIDatastore` failure, which saw the exact same image unpack take ~7m29s under ~30% iowait/load ~3.8-3.95 and missed the deadline by only 17 seconds. Download/verify itself was fast here (content tree reached LOADED at 04:09:43, only ~1m50s after creation), so the entire 10-minute RUNNING-state budget was consumed by the subsequent containerd image-unpack step, not by downloading.

This is the same underlying root cause as the 2026-11-22 (run #38) entry in the ledger for `TestEVEUpgradeKVMtoKVMWithOCIDatastore` (same image, same symptom: slow unpack under disk I/O contention eating the whole 10-minute timeout budget), though that one is a different test (`TestEVEUpgradeKVMtoKVM` here vs. `...WithOCIDatastore` there) and only one night old, so I'd call it an emerging/recurring environment performance issue (since 2026-11-22) rather than a one-off, though not yet repeated enough times to be fully "known" in the ledger sense.
#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 10m0.000999987s (excluding download) waiting for app "629b5241-e471-4f43-affc-ab50f3514f0e" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: BOOTING)
```

##### Claude's conclusion

Load average and iowait (~23-33%) confirm continued disk contention, consistent with the earlier failures in this same run and the prior night's ledger entry.

**Root cause:** This is the same disk-I/O-contention pattern already identified twice tonight. Live device logs show `volumemgr` kicked off `CreateVolume` for the app's root volume (same 56.7MB OCI image `lfedge/evetest-ubuntu-ctr@sha256:333e5cba92...`) at 04:53:19.349, and `createContainerVolume(...) DONE` didn't fire until 04:59:44.650 — ~6m25s just to unpack the image, consuming nearly the entire 10-minute RUNNING-state budget. The app then raced through INSTALLED → BOOTING (bootTime 05:00:06.23) and the test's `WaitUntilAppIsRunning` timed out at 05:00:08.966, but the app reached RUNNING live at 05:00:12.98 — only ~4 seconds after the timeout fired. `uptime`/`vmstat` on the device right now still show load average 2.84–4.37 on a 4-vCPU VM with 7-33% iowait, consistent with ongoing disk contention.

This shares the same root cause as the `TestEVEUpgradeKVMtoKVM` failure earlier in this very suite run (recorded in `live-investigation.md`: slow unpack of the same image under disk contention, missing the deadline by seconds) and matches the `TestEVEUpgradeKVMtoKVMWithOCIDatastore` entry from the prior night (2026-11-22, run #38) in `live-ledger.md`, which saw the identical image/unpack pattern (~7m29s unpack, missed by 17s). This is a recurring, known issue first logged 2026-11-22 and now reproducing on consecutive nights with two different tests in the same suite — it looks like an environment-level performance regression (slow/contended disk I/O during container image unpack) rather than an EVE logic bug, and the fixed 10-minute timeout budget leaves essentially no margin for it.

## [2026-11-22 -- 0.0.0-16.0-stable-f3142331 (run #38)](https://github.com/lf-edge/eve/actions/runs/44978581836)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/38/)

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 10m0.000041922s (excluding download) waiting for app "b1d7ffa6-7cfc-494e-b498-a53cebc050b0" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

###### Root cause

This is a performance/timeout issue, not a logic bug. Device logs show the volume's `CreateVolume` → `UnpackClientImage` for the OCI container (`lfedge/evetest-ubuntu-ctr@sha256:333e5cba...`, ~56.7MB per `doUpdateContentTree: total size changed from 1240 to 56700535`) started at 03:58:58.007 and didn't finish (`createContainerVolume(...) DONE` / `PrepareContainerRootDir` logging the image config) until 04:06:27.146 — about **7m29s** to unpack a modest-sized image, with no errors logged in between (the only containerd-related log in that window is a benign "snapshot ... does not exist: not found" pre-create cleanup message). Because the test's RUNNING-state timeout is 10 minutes *excluding download time* and download had already been subtracted, this unpack alone consumed nearly all of the budget, and the test gave up (`WaitUntilAppIsRunning` timed out at 04:06:37, with last observed state INSTALLED) just **17 seconds** before the app actually reached BOOTING/RUNNING (bootTime 04:06:54, confirmed live via `evetest eve app-info`, which now shows the app already at RUNNING with containerd-shim/domain running). The device currently shows ~30% iowait and load average ~3.8-3.95 on a 4-vCPU VM, consistent with slow/contended disk I/O during the image-unpack step rather than a stuck process.

This does not share a root cause with the earlier `TestEVEUpgradeKVMtoKVM` test in the same suite run (that one completed and left its own logs, with no indication of trouble). I found no prior occurrence of `TestUpgradeSuite`/`TestEVEUpgradeKVMtoKVMWithOCIDatastore` in the ledger (`live-ledger.md` only has one entry, for 2026-11-21, covering `TestAppRoutingSuite`/`TestLocalNetworkInstanceSuite` failures), so this is not a previously known/recurring issue per the ledger — it appears to be a new, environment-driven slow-unpack/timeout flake.

## [2026-11-21 -- 0.0.0-16.0-stable-6ada0c8b (run #33)](https://github.com/lf-edge/eve/actions/runs/44858818992)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/33/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 2.482s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"cea66d72-e546-48f1-9072-0d2859a38149"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795231767  nanos:793036503}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

###### Root cause

The failure is a transient NI route-convergence race, not a real product bug. The harness log shows `multi-port-ni` going `INIT -> ERROR` at 03:29:28 with "not matching any port" errors for the `internet`/`httpserver`-labeled static routes, then recovering to `ONLINE` on its own just 9 seconds later at 03:29:37 (confirmed in `TestPropagatedRoutes/TestLocalNIWithMultiplePorts` output and corroborated by the live `zedagent` ZInfoDevice snapshot, which shows `eth0`/`eth2` momentarily erroring with "no suitable IP address available" around the same timestamp — i.e. management port IPs briefly disappeared/reappeared while the new NI config was being applied).

`TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go:686`) uses `.StopIf(niHasError)` on the NI-online wait, so it aborts after only ~2.5s the moment the NI reports `ERROR`, instead of tolerating it. This is a known, documented race: `evetest/tests/networking/netinst_test.go` explicitly notes (lines ~48 and ~564) that `StopIf(niHasError)` is *intentionally not used* for the equivalent `TestLocalNI` wait, because "zedrouter/NIM races can briefly flag NI as errored before settling — the eventual ONLINE is what matters." `TestLocalNIWithMultiplePorts` doesn't follow that same precaution for its initial wait, so it is susceptible to exactly this race, and that's what happened here.

This is unrelated to the earlier `TestPropagatedRoutes` test in this run (which passed cleanly in 218s). I found no local ledger/known-issues file in the repo to cross-reference for recurrence history, but the pattern is explicitly called out as a known, previously-handled race elsewhere in this same test file, suggesting it's a recognized but not-yet-fully-guarded issue in this particular test.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestMoveAppBetweenNIs

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x941793c8940>: 
    failed to execute script over SSH for app 89af5480-e061-4324-a681-7c349dec7b81: Process exited with status 1 (stderr: )
    {
        msg: "failed to execute script over SSH for app 89af5480-e061-4324-a681-7c349dec7b81: Process exited with status 1 (stderr: )",
        err: <*ssh.ExitError | 0x9417901f1c0>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

SDN reports no errors, ruling out network-emulator-side misconfiguration.

Root cause: `TestMoveAppBetweenNIs` failed at the very first connectivity assertion (ping1 → pong, both freshly deployed on NI "n1") with ping exiting status 1 (100% packet loss, no SSH/script error). Device-side logs show `pong`'s AppNetworkStatus only flipped `IPv4Assigned: true` at 03:26:51.19 (DHCPACK recorded), and its guest then re-sent two more back-to-back `DHCPREQUEST`/`DHCPACK` exchanges at 03:26:55.85-55.86 — i.e. pong's own guest network was still re-negotiating/settling only ~4 seconds before ping1 actually issued the ICMP probe at ~03:27:00. `ping1`'s equivalent DHCP/IP-assignment settled earlier and more cleanly (single DHCPACK at 03:26:46.39), and its own SSH connected fine. The bridge (`bn1`), vifs, and ACLs (ICMP allow-all on both `nbu1x1`/`nbu1x2`) were all correctly configured at the time, and SDN reports no errors, so this looks like a guest-readiness race rather than a config/NI/SDN problem: the test's `WaitUntilAppIsRunning`/VIF-IP-in-subnet check only waits for EVE's own pillar state, not for the pong guest's network stack to fully stabilize, so the first ping can land before pong's container has finished configuring its interface. TestLocalNI and TestNIReplace, which ran earlier in this same suite invocation, both passed, so this isn't a shared root cause from an earlier failure in this run. I found no ledger/known-issues file in the repo to check against, so I can't say whether this is a previously tracked recurring flake.
