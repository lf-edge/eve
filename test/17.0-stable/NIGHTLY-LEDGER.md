# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2026-12-21 -- 17.0.2-rc3 (run #175)](https://github.com/lf-edge/eve/actions/runs/50704501337)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/175/)

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

###### Root cause assessment

This is the same known, recurring `zedkube`/`zedmanager` failover-designation deadlock documented repeatedly in the ledger for this exact test. Live state confirms it: `edge-dev1` (the app's designated node) is `NotReady`/`SUSPECT` after being powered off, while `edge-dev2` and `edge-dev3` are `Ready`, yet a live `kubectl get vmirs -A` / `kubectl get vmi -A` on `edge-dev2` returns **"No resources found"** on both — no VMIRS exists anywhere in the cluster, consistent with the test's "found []" failure at `purge_during_failover_test.go:169`. Live `zedkube`/`zedmanager` logs on `edge-dev2` show the identical stuck loop described in the ledger: `checkAppsStatus` continuously reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` for the app (`5c7f8c4b-9403-4569-8ad9-46942b86cc88`), and `zedmanager.getKubeAppActivateStatus` logs `"not designated"` with `publishAppInstanceStatus ... suppressed` repeating every ~10s from well before the timeout through the current moment — the app is never (re-)designated to any surviving node, so no VMIRS is ever created.

Per `live-ledger.md`, this exact failure signature for `TestVMAppPurgeDuringFailover` is a known, recurring issue first seen 2026-11-15/19 and recurring on nearly every nightly run since, most recently captured in this same ledger on 2026-12-20 (run #170) with an identical root-cause description — tonight's occurrence is a continuation of that same unresolved bug, not a new regression. The broker host is healthy (15% CPU, no swap used, ample free memory), ruling out infra contention as a contributing factor.

### TestNodeClusterSuite: failure analysis

#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
Device "edge-dev3": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

**Root cause:** Both `edge-dev1` and `edge-dev3` hit the chronic early-boot mdev/udev-coldplug OOM-killer storm. Live console output for both devices shows hundreds of `mdev`/`udevd` processes being killed by the OOM-killer during early userspace bring-up (`uptime ~176-300s` on edge-dev1, `~18-21s` on edge-dev3), with udevd workers being signal-9'd while handling module coldplug events, followed directly by a fresh GRUB/BIOS boot sequence and no panic/oops/kcrash text in between — i.e. an unexplained external hard reset, not a captured kernel panic. This matches `evetest eve info`'s `lastRebootReason:"Unknown reboot reason - power failure or crash"` with `restartCounter:1` on both devices (edge-dev1 at 02:53:33Z, edge-dev3 at 02:53:23Z). `gotest.json` confirms the test itself passed every functional checkpoint (`app-is-running`, `tie-breaker-placement-verified`, `tie-breaker-drained`, `tie-breaker-longhorn-verified`) and only failed on the `Close()` reboot-count assertion. The broker is healthy (49% CPU, no swap, 72% VM memory assigned — not overcommitted), ruling out host contention. This is a known, recurring issue per `live-ledger.md`: the identical signature for this exact test was first seen 2026-12-07 (run #113, on edge-dev1) and recurred again 2026-12-19 (run #165, on edge-dev3) — tonight's failure is the same long-standing, unfixed early-boot OOM bug, now hitting both edge-dev1 and edge-dev3 simultaneously, not a new regression.
#### TestClusterToSingleConversion

##### Failure

```
Device "edge-dev3": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

###### Root cause

`edge-dev3` took a genuine kernel panic during the cluster-ready wait, well before the test's own deliberate reboot. Its `/persist/kcrashes/dmesg-2026-12-21T03:20:44+00:00.log` shows CPU#3 soft-locked for 22s (kernel uptime 464s) inside the `switchdev_deferred_process_work` workqueue, with the stuck stack `cache_tag_flush_range → intel_iommu_tlb_sync → __iommu_dma_unmap → vring_unmap_one_split → virtnet_poll → net_rx_action`, escalating to `Kernel panic - not syncing: softlockup: hung tasks` and an automatic kdump reboot. This matches the harness exactly: `edge-dev3` rebooted once unexpectedly (restart counter 0→1, boot 03:23:15) while waiting for the 3-node cluster to become ready, then rebooted again as expected (restart counter 1→2, boot 03:28:15, `lastRebootReason: BootReasonKubeTransition`) when the test withdrew the cluster config — pushing the total to 2 against the expected baseline of 1.

This does **not** share a root cause with the earlier `TestTieBreakerCluster` failure recorded in this run's `live-investigation.md` — that one was the OOM-killer/unexplained-hard-reset mechanism (no kcrash captured), whereas this one is a confirmed, captured kernel panic; different mechanism, even though both happened to hit `edge-dev3` in the same nightly run. It **is** a known, long-recurring issue per `live-ledger.md`: this exact IOMMU/virtio-net `cache_tag_flush_range`/`intel_iommu_tlb_sync`/`virtnet_poll`/`switchdev_deferred_process_work` softlockup-panic signature was first recorded 2026-12-03 (run #93), and has hit this very same test, `TestClusterToSingleConversion`, before — on 2026-12-04 and again on 2026-12-08 (run #118) — plus numerous other tests/devices across many nights since. This is a long-standing, unfixed EVE kernel networking-driver (bridge + virtio-net + IOMMU TLB-flush) reliability bug, not a new regression.

No PR diff was supplied for this investigation, so no RELATED line is given.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000196837s (excluding download) waiting for app "e4113869-a511-4c7c-a859-a553e2326c91" (app-2) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence on `edge-dev` confirms the app genuinely got stuck in `RESOLVING_TAG`: `volumemgr` logs show `MaybeAddResolveConfig for dd518070-c954-4199-9d93-cf10bcdb6d3f` (content tree `app-2-image`, image `lfedge/evetest-ubuntu-ctr:1.2`) fired at `02:09:14`, but `downloader` never logs a single entry for that content tree/image afterward — no resolve attempt, no error, no `ResolveStatus`. Meanwhile the sibling content tree for `app-1` (`553c5eb0…`) resolved and downloaded normally in the same window (`02:12:04` `handleResolveStatusImpl`), so the downloader process itself was alive and functioning, just silently dropping this one resolve request. `/run/downloader/ResolveStatus/` on the device only contains a `restarted` marker, never a status file for this content tree, and `volumemgr` kept retrying every ~6s ("waiting for content tree status app-2-image to be LOADED") for the full 5-minute test timeout with no progress.

This is the same known, long-recurring bug already catalogued multiple times in `live-ledger.md` for this exact test (`TestSwitchNIDeletedWithAppsAttached`): the downloader's OCI tag-resolve path silently wedging with no timeout, first attributed on 2026-11-15 (run #19) and recurring on 2026-11-17, 2026-11-23, 2026-11-26/27, 2026-11-28, and 2026-12-01 (with 2026-11-17 and 2026-11-23 specifically on this same test). Tonight's occurrence is another instance of that same unfixed issue, not a new regression. Broker host is moderately loaded (32% CPU, 73% of memory assigned to VMs, no swap) but not overcommitted, so infra contention doesn't look like the cause. No other paused failure exists in this run to compare against.

## [2026-12-20 -- 17.0.2-rc3 (run #170)](https://github.com/lf-edge/eve/actions/runs/50562389797)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/170/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7796  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"U8L193FK"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd6"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd5"}  storageList:{device:"nbd13"}  storageList:{device:"nbd3"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd10"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/hostfs"  total:282}  bootTime:{seconds:1797735105}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr50562389797-17.0.2-rc3-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"93057df5-cc84-4185-bb4a-573a21b4a80f"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-20T02:52:25.391273192Z"  lastRebootTime:{seconds:1797735145  nanos:391273192}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797735230  nanos:881556471}  lastSucceeded:{seconds:1797735659  nanos:875583276}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1797735659  nanos:875342904}}  usage:PhyIoUsageMgmtOnly  networkUUID:"0773afa3-39dd-4dd1-b0ca-e5d8370c510b"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797735230  nanos:881556471}}  pnac_status:{}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1797735599  nanos:759281210}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"5cef9e1d-7245-4ef5-a001-bb8e41a5357d"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797735230  nanos:881556471}}  pnac_status:{}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797735659  nanos:864794012}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"83f6de15-921d-4ee3-84b6-b69a78263c55"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797735230  nanos:881556471}}  pnac_status:{}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.5.25:53: skipped nameserver 10.35.5.25: DNS server is from a different network"  timestamp:{seconds:1797735659  nanos:863540349}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"0b5ba340-7d55-453f-90ca-a75ed94f6080"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797735230  nanos:881556471}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797735218  nanos:265980178}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"m\x8f\xab;\xb5h\xdb\x0c\xb0\xeb\xc0\x9d|\xf1X\xaf]|\xda\xfb\xfc\xc8\xda3\xb32\xc3\rZE\x10"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Host is healthy (15% CPU, no swap used, ample memory), ruling out infra contention as a cause.

**Root cause:** This is a confirmed recurrence of a known, recurring `TestDNSFunctionality` bug. Live `DeviceNetworkStatus` on the paused device shows `eth2` has a configured DNS server (`10.35.7.25`) and is `Up`, yet its controller-connectivity test fails with `LastError: "...interface eth2: no DNS server available"` (last failed 03:00:59, matching the test timeout) — the test's "DPC is healthy" condition never passes because `eth2` falsely reports no DNS server despite having one configured. `eth3`'s concurrent error ("DNS server is from a different network") is the DNS-resolution error the test actually expects on that port, so `eth2`, not `eth3`, is the blocker. Per `live-ledger.md`, this exact signature (`eth2` falsely reporting "no DNS server available" despite a configured server) was first seen 2026-11-29 (run #73), recurred 2026-11-30 (#78), and again 2026-12-13 (#135) — tonight's failure is the same ongoing, unresolved bug, not a new regression. Broker host is healthy (15% CPU, no swap, ample free memory/storage), ruling out environment contention. No PR diff was provided for this investigation, so no relatedness verdict applies.

### TestNativeKubeSuite: failure analysis

#### TestKubeLoadBalancerNetworkingWithoutFlowLogging

##### Failure

```

Told to stop trying after 30.001s.
kubectl apply manifest:
apiVersion: v1
kind: Namespace
metadata:
  name: svc-test
---
apiVersion: v1
kind: Pod
metadata:
  name: lb-http
  namespace: svc-test
  labels:
    app: lb-http
spec:
  containers:
  - name: lb-http
    image: lfedge/evetest-ubuntu-ctr:1.2
    command: ["perl", "-e", "use IO::Socket::INET;\n$s = IO::Socket::INET->new(Listen=>20, LocalPort=>$ARGV[0], ReuseAddr=>1) or die $!;\nwhile ($c = $s->accept) {\n  while (defined($l = <$c>) && $l =~ /\\S/) {}\n  print $c \"HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\n$ARGV[1]\\n\";\n  close $c;\n}", "80", "lb-http-ok"]
    ports:
    - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: lb-http
  namespace: svc-test
spec:
  type: LoadBalancer
  selector:
    app: lb-http
  ports:
  - port: 80
    targetPort: 80
---
apiVersion: v1
kind: Pod
metadata:
  name: lb-https
  namespace: svc-test
  labels:
    app: lb-https
spec:
  containers:
  - name: lb-https
    image: lfedge/evetest-ubuntu-ctr:1.2
    command: ["perl", "-e", "use IO::Socket::INET;\n$s = IO::Socket::INET->new(Listen=>20, LocalPort=>$ARGV[0], ReuseAddr=>1) or die $!;\nwhile ($c = $s->accept) {\n  while (defined($l = <$c>) && $l =~ /\\S/) {}\n  print $c \"HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\n$ARGV[1]\\n\";\n  close $c;\n}", "443", "lb-https-ok"]
    ports:
    - containerPort: 443
---
apiVersion: v1
kind: Service
metadata:
  name: lb-https
  namespace: svc-test
spec:
  type: LoadBalancer
  selector:
    app: lb-https
  ports:
  - port: 443
    targetPort: 443

kubectl apply failed: failed to execute script over SSH for EVE device edge-dev: SSH command on 172.20.20.57:22: context deadline exceeded (stderr: )
```

##### Claude's conclusion

###### Root cause

The EVE device under test (`edge-dev`, 172.20.20.57) suffered an unexpected reboot mid-suite: the console log shows the VM's console going silently from a live shell straight into GRUB/firmware boot again at `01:54:30` (no kernel panic, OOM, or watchdog trace — i.e. not a software-triggered reboot, more consistent with an external VM reset), right in the gap between `TestKubeServiceNetworkingWithFlowLogging` finishing at `01:51:44` and `TestKubeLoadBalancerNetworkingWithoutFlowLogging` starting. After that reset, the `/persist` partition's ext4 filesystem UUID changed (`6312a373-…` → `b3aee9c6-…`) and every file under `/persist` now has a creation time of `01:54`-`02:02` with no `/persist/reboot-reason` file — concrete evidence that `storage-init` hit an `fsck` failure on P3 and wiped/recreated it (per `pkg/storage-init/storage-init.sh`'s "appears to be corrupted, recreating it" path), which also explains `lastRebootReason: "NORMAL: First boot of device"`. Losing `/persist` wiped the device's pillar identity, and Adam's log confirms it: the device re-registered under a brand-new UUID (`546969e8…` → `8e8570a3…`), briefly returning "config not found" at `01:56:07` while it re-onboarded. That re-provisioning (vault, kubevirt/k3s, certs all rebuilding from scratch) is why the test's `kubectl apply` over SSH got `context deadline exceeded` — the device wasn't just slow, it was mid full-reinit and never came back within the 30s retry budget.

This specific test/failure does not appear anywhere in the ledger, so it isn't a known/recurring issue — this looks like a one-off infrastructure hiccup (an unexplained VM reset) that happened to trigger a pre-existing storage-init reformat-on-fsck-failure behavior, rather than an EVE application bug. No PR diff was provided for this investigation, so no relatedness verdict applies.
#### TestKubeLoadBalancerNetworkingWithFlowLogging

##### Failure

```

Timed out after 300.000s.
kube-vip must assign a virtual IP to service lb-http
Expected
    <string>: 
not to be empty
```

##### Claude's conclusion

No prior occurrences found in the ledger — this is not a known/recurring issue.

###### Root cause

Live evidence on the device shows this is a separate, freshly-booted device (`lastRebootReason: "NORMAL: First boot of device"` at 02:07:21) that is distinct from the earlier `TestKubeLoadBalancerNetworkingWithoutFlowLogging` failure's device — evetest's own harness log even says "Previous test failed; not reusing its devices" — so this is **not** the same root cause as that earlier failure (the /persist-wipe/re-provisioning incident).

The actual chain here: `kube-init`'s log (`/persist/kubelog/k3s-install.log`) shows the device spent its first ~15 minutes stuck in the `IMPORTING` phase because several prestaged image tarballs were missing (`upstream image tarball ... not found, skipping (will pull on first use)`), and `k3s.log` confirms repeated image-pull timeouts against the local registry proxy at `192.168.170.2:5002` (e.g. `virt-launcher`/`virt-controller` pulls timing out), plus kubelet "Housekeeping took longer than expected" and slow embedded-etcd SQL warnings throughout — all consistent with CPU/IO contention on the device during bootstrap (the `svc-test` pods themselves only became Running at 02:17:20/02:17:31, 3 minutes after the test started waiting). Right as the 300s VIP-wait window was about to expire, `kube-init` detected the k3s CA had been rewritten, triggered a full k3s restart (`02:22:13`) and then explicitly "recycled 32 controller pod(s) on edge-dev after datastore migration" (`02:23:37`) — this is a normal/scripted part of EVE's single-node kubevirt bootstrap sequence, but it tore down and respawned `kube-vip-ds`/`kube-vip-cloud-provider` (confirmed still `ContainerCreating` at ~22s old when checked live) right before the deadline, so the VIP was never assigned in time. This isn't in the ledger, so it's not a previously-known recurring failure — it looks like a one-off case of slow/contended bootstrap unluckily colliding with the scheduled post-import datastore-migration recycle.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```

Timed out after 480.000s.
app 2ea3dfdd-4b90-416b-9453-d0ec2d562bed never served its readiness marker at http://172.20.20.180:8083/
The function passed to Eventually returned the following error:
    <*url.Error | 0xa9d64702c60>: 
    Get "http://172.20.20.180:8083/": dial tcp 172.20.20.180:8083: connect: no route to host
    {
        Op: "Get",
        URL: "http://172.20.20.180:8083/",
        Err: <*net.OpError | 0xa9d64a098b0>{
            Op: "dial",
            Net: "tcp",
            Source: nil,
            Addr: <*net.TCPAddr | 0xa9d64702600>{
                IP: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 172, 20, 20, 180],
                Port: 8083,
                Zone: "",
            },
            Err: <*os.SyscallError | 0xa9d640057c0>{
                Syscall: "connect",
                Err: <syscall.Errno>0x71,
            },
        },
    }
```

##### Claude's conclusion

###### Root cause assessment

Live investigation on `edge-dev3` (172.20.20.180) shows this is a guest-VM boot/network failure isolated to a single app, not an EVE or host infrastructure bug. The test's third VM (`vm3`, app `2ea3dfdd...`) was reported `RUNNING` by zedkube/kubevirt at 02:21:24, and its domain metrics in the device log confirm the qemu process is alive and consuming CPU continuously through the current moment — but it never completed DHCP:

- `dnsmasq.leases/bn1` only has a lease for `vm2` (`10.11.12.2`); there's no lease for `vm3`'s MAC/`10.11.12.3`, even though `dnsmasq`'s static host reservation for `vm3` was written correctly (`dhcp-hosts.bn1/1a:64:90:6b:3a:92.inet` → `10.11.12.3`).
- Host kernel dmesg shows the entire host-side plumbing for `vm3` came up cleanly within ~1s at 02:21:21–22 (`nbu1x2`→`bn1` and `tap6c270ef2f25`→`k6t-...` bridges entering forwarding state, no errors).
- iptables DNAT (`8083→10.11.12.3:80`) and FORWARD-apps ACL rules for `vm3` are correctly present, identical in structure to `vm2`'s working rules.
- Despite this, `10.11.12.3` shows `FAILED` in the host's ARP table right now, and both `evetest sdn ssh curl` and a direct `curl` from `edge-dev3` to `10.11.12.3:80` get "Host is unreachable" — while the same checks to `vm2` (`10.11.12.2`/8082) succeed immediately and return the readiness marker.
- Host itself shows no I/O contention (vmstat wa ~1-2%, load moderate) and broker status shows a healthy host (20% CPU, no swap), ruling out resource contention as the cause.

Together this points to `vm3`'s guest OS never bringing up its network interface/completing DHCP, even though the EVE-side network path (bridge, veth, DNAT, static DHCP reservation) was provisioned correctly and promptly — a guest-boot networking failure inside this specific VM instance, not a zedrouter/dpcreconciler defect.

This does not match any of the recurring signatures in `live-ledger.md` for `TestDNIDandBackupDNID`/`TestNodeClusterResilienceSuite` (zedkube/zedmanager failover deadlock, IOMMU/virtio-net kernel panics, early-boot OOM storms, or silent host freezes) — none of those involve a readiness-marker/DHCP-lease failure for an already-`RUNNING` app while a sibling app on the same node and bridge works fine. I did not find this exact "no DHCP lease / ARP FAILED for one VM's static reservation despite good host network state" signature anywhere in the ledger, so this appears to be a new failure mode for this test rather than a known recurring one. No other failure is currently paused in this same run to compare for a shared root cause.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host is at 25% CPU, no swap, moderate load — healthy. Infra contention is not the cause.

###### Root cause assessment

This is the identical, known recurring `zedkube`/`zedmanager` failover-designation deadlock documented repeatedly in the ledger for `TestVMAppPurgeDuringFailover`. Live logs on `edge-dev3` right now (confirmed via `evetest eve logs`) show tonight's app (`bb2f9f5a-086a-4416-ae77-7b93ffa86d82`, scheduled on `edge-dev1` at 02:55, failed over to `edge-dev3` at 03:03:58 after `edge-dev1` was powered off and went `SUSPECT`) stuck in an unchanging loop: `zedkube.checkAppsStatus` repeatedly reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, while `zedmanager.getKubeAppActivateStatus` logs "not designated" and `publishAppInstanceStatus ... suppressed` continuously from the purge at 03:03:58 through the timeout — exactly the deadlock signature that prevents a replacement VMIRS from ever being created, matching tonight's `found []` failure at `purge_during_failover_test.go:169`. The broker is healthy (25% CPU, no swap), ruling out infra contention. Per the ledger, this is a known/recurring issue for this exact test, first seen 2026-11-15/19 and recurring on nearly every nightly run since (most recently run #160 on 2026-12-18 and run #155 on 2026-12-17). This does not share a root cause with the other failure already investigated in this run (`TestDNIDandBackupDNID`, a guest-VM DHCP/boot-networking failure on `edge-dev3` for a different app) — these are two independent, co-occurring issues tonight.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-pr50562389797-17.0.2-rc3-kvm-amd64
```

##### Claude's conclusion

Only one prior occurrence (2026-12-13, run #135), so this is a recurring but not yet fixed issue. No PR diff was supplied for this investigation.

###### Root cause

The device never actually completed the baseos install — it's wedged, not slow. `BaseOsStatus` for `0.0.0-pr50562389797-17.0.2-rc3-kvm-amd64` sits in `State:107` (`LOADING`), while the matching `ContentTreeStatus` reached `State:108` (`LOADED`) at 100% (`CurrentSize == TotalSize == 809029751`), so the OCI image is fully downloaded/verified and sitting in the content store. `baseosmgr`'s log shows it handed the install to its worker at `01:56:01.445` (`installWorker to install ... to IMGB`, `WriteToPartition IMGB, /dev/vda3`) and then produced **zero** further log lines — no `installWorker DONE`, no error — through the ~20 minutes of live uptime observed, and `zedagent`'s periodic device-info publishes keep reporting `status:LOADING downloadProgress:100` unchanged the whole time. `zedbox` is alive and not CPU-starved (~11% CPU, steady), and the broker host is healthy (23% CPU, no swap, abundant free memory/storage), ruling out resource contention; `TestEVEUpgradeKVMtoKVM` (plain HTTP-datastore) in the same run passed, confirming this is specific to the OCI-datastore install path, not a run-wide problem.

This is the same failure signature recorded in the ledger from 2026-12-13 (run #135): `zboot.WriteToPartition`'s CAS/containerd-backed `registry.Puller` getting stuck after the first write to the raw partition, with no timeout or error surfaced back through the worker result channel. It is a known, recurring (if infrequent — only one prior occurrence found) issue affecting the OCI-datastore baseos install path, not a new regression, and not something introduced by this run specifically.

## [2026-12-19 -- 17.0.2-rc3 (run #165)](https://github.com/lf-edge/eve/actions/runs/50422115166)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/165/)

### TestDeviceConnectivitySuite: failure analysis

#### TestLACPBond

##### Failure

```

Timed out after 600.001s.
Expected to satisfy: LACP bond has IP, no errors and reports LACP status
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7796  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"G8GIBJ4H"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.17.25:53"  DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd10"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd15"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd4"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/clear"}  bootTime:{seconds:1797648348}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"17.0.2-rc3-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"106ceac4-46a7-4602-9f17-5c282e15f2aa"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-19T02:46:23.602145467Z"  lastRebootTime:{seconds:1797648383  nanos:602145467}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797648429  nanos:976327588}  lastSucceeded:{seconds:1797648738  nanos:820787512}  ports:{ifname:"eth0"  name:"ethernet0"  free:true  proxy:{}  macAddr:"da:39:78:d0:19:f2"  dns:{}  up:true  err:{timestamp:{seconds:1797648738  nanos:820664448}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"00000000-0000-0000-0000-000000000000"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797648429  nanos:976327588}}  pnac_status:{}}  ports:{ifname:"eth1"  name:"ethernet1"  free:true  proxy:{}  macAddr:"da:39:78:d0:19:f2"  dns:{}  up:true  err:{timestamp:{seconds:1797648738  nanos:820669790}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"00000000-0000-0000-0000-000000000000"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797648429  nanos:976327588}}  pnac_status:{}}  ports:{ifname:"bond1"  name:"lacp-bond"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  IPAddrs:"fe80::2521:9315:40a1:ef34"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via bond1 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface bond1: no DNS server available"  timestamp:{seconds:1797648438  nanos:194198066}  severity:SEVERITY_ERROR}  networkUUID:"540e0f11-6048-46af-b55c-472e1ffb70a2"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797648429  nanos:976327588}}  pnac_status:{}  bond_status:{mode:BOND_MODE_802_3AD  mii_monitor:{enabled:true  polling_interval:100}  arp_monitor:{}  lacp:{lacp_rate:LACP_RATE_FAST  active_aggregator_id:1  partner_mac:"ca:fe:fe:80:68:22"  actor_key:9  partner_key:9}  members:{logicallabel:"ethernet0"  mii_up:true  lacp:{aggregator_id:1  actor_churn_state:BOND_LACP_CHURN_STATE_NONE  partner_churn_state:BOND_LACP_CHURN_STATE_NONE}}  members:{logicallabel:"ethernet1"  mii_up:true  lacp:{aggregator_id:1  actor_churn_state:BOND_LACP_CHURN_STATE_NONE  partner_churn_state:BOND_LACP_CHURN_STATE_NONE}}}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.21.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.20.21.146"  IPAddrs:"fe80::dc67:f3f6:a728:bc18"  defaultRouters:"172.20.21.1"  dns:{DNSservers:"10.16.17.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1797648738  nanos:820638717}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"8131d366-1116-4195-b4bb-a7aa5bbfd463"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797648429  nanos:976327588}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797648413  nanos:695780539}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x11\xa3S\xbcV!h\x18X^h\xb6\xc2g.\xf2\x80b\x85\x0c\x85c?\xf9\xc4f\x94\xc9\xfa\xe0\x88\xde"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1797648423  nanos:288593817}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

The LACP bond (`bond1`) is healthy — LACP state, DHCP, and IP assignment (`172.20.20.123`) all completed normally — but `nim`'s periodic controller-connectivity test (`timer.port.testinterval`, default 300s) took two full test cycles (10 minutes, not the usual 5) to clear a one-time transient `bond1` failure, pushing past the test's fixed 600s timeout. Live device logs show: at 02:47:18 `bond1` hit a transient `"no DNS server available"` error on its very first real HTTP test, while the equal-cost `eth2` interface succeeded in the same cycle; per `VerifyAllIntf`'s logic (`pkg/pillar/controllerconn/send.go:416-630`), once one mgmt interface of a given cost succeeds, remaining same-cost interfaces are only "dry-run" tested afterward, and a dry-run success is deliberately *not* recorded if the interface's cost isn't strictly greater than the already-working interface's cost (to avoid masking a stale real-test failure) — so `bond1`'s stale error persisted through the 02:52:18 cycle (where only `eth2` got a real retest and cleared) and only got a real re-test (via the interface rotation) at 02:57:18, where it finally cleared, 9s after the test's 600s budget expired.

This is the same known, recurring *pattern* already in the ledger for `TestLACPBond` — the 2026-12-04 entry documented an almost identical case (a transient bond1 error resolving just seconds past the 600s window, there attributed to `DpcMinTimeSinceFailure`'s 5-minute gate), and the ledger explicitly tracks this general "fixed periodic test interval landing right at a test's fixed timeout" bug class across several other tests. This occurrence is a variant of that same class — here the dry-run/rotation shadowing in `VerifyAllIntf` caused a *second* 5-minute interval to be needed — so it is a known, unfixed issue, not a new regression, dating back to at least 2026-12-04 for this exact test.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```
Device "edge-dev2": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

**Root cause:** `edge-dev2`'s pillar logs run completely normally through `01:29:07.963` (routine periodic metrics diffs), then go **totally silent** — no further log lines of any kind — until `01:40:30.520`, when a brand-new `Linux version 6.12.96-linuxkit...` boot message appears, followed by `Reboot reason: UNKNOWN: reboot reason - power failure or crash` at `01:40:55`. There is no panic, oops, softlockup, or OOM-killer text anywhere in the device logs or console output, and `/persist/kcrashes` doesn't exist on the device — this is a silent VM freeze followed by a hard reset (likely the hypervisor/watchdog force-resetting an unresponsive VM), not a captured kernel crash. The post-reboot vault also came up `locked`/`mismatchingPcrs:[14]` before re-unlocking via TPM escrow, consistent with an abrupt, uncontrolled power loss rather than a clean reboot. `evetest broker status` shows the host moderately loaded (24% CPU, load ~22-29 on 96 cores, 74% VM memory assigned, no swap) — not overloaded, though it can't fully rule out contention as a contributing factor, consistent with prior ledger notes that this signature recurs under both loaded and idle hosts.

This is a known, recurring issue: the exact "clean logs → total silence → fresh boot with `Unknown reboot reason - power failure or crash`, no panic trace" signature was already recorded against this very test (`TestDNIDandBackupDNID`, then on `edge-dev3`) in the ledger entry for 2026-12-14 (run #140), which itself traced the pattern back to similar silent hard-resets first seen 2026-12-03/2026-12-04/2026-12-05/2026-12-07/2026-12-08. So this is a continuation of that long-standing, unresolved infrastructure/VM-freeze issue, not a new regression — no PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker is healthy (41% CPU, no swap, 69% of host memory assigned), so infra contention isn't the driver. This matches the known mechanism exactly.

**Root cause:** This is the same known, recurring `zedkube`/`zedmanager` failover-designation deadlock documented repeatedly in the ledger for `TestVMAppPurgeDuringFailover` (first seen 2026-11-15/19, recurring on nearly every nightly run since, most recently last night 2026-12-17 run #155, and the night before that in run #160 which this very investigation session already analyzed). Live logs on `edge-dev2` right now confirm the identical signature with tonight's app UUID (`a07d0461-...`): `zedkube.checkAppsStatus` loops every ~5-10s reporting `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, while `zedmanager.getKubeAppActivateStatus` continuously logs "not designated" and `publishAppInstanceStatus ... suppressed` — the app stays permanently `HALTED`/undesignated after the purge, so no replacement VMIRS is ever created, exactly matching the test's `found []` failure at `purge_during_failover_test.go:169`. The gotest.json timeline shows the app scheduled and RUNNING on `edge-dev1` at 02:40:41, then the purge presumably issued before the 900s `Eventually` wait expired at 03:04:12, consistent with this deadlock pattern. Broker status shows the host moderately loaded but not overloaded, ruling out infra contention as the cause. This does not share a root cause with the earlier `TestDNIDandBackupDNID` reboot failure investigated in this run (that was a silent VM-freeze/hard-reset issue, unrelated to this kubevirt designation deadlock) — these are two independent, separately-known recurring bugs co-occurring in tonight's run.
#### TestClusterPVCRedownload

##### Failure

```
Device "edge-dev2": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

Broker host is moderately loaded (21% CPU, no swap, 72% of memory assigned), not overloaded — ruling out gross infra contention as the primary driver.

###### Root cause

**Known, recurring boot-time OOM-killer storm turning fatal with a silent hard reset.** Live `edge-dev2` console output shows that during its very first boot (started 03:11:41), starting at kernel uptime ~192s, `mdev`/`udevd`/`kworker` repeatedly invoked the OOM-killer in an unbroken loop for over 100s; at uptime ~305s the storm ends with `udevd` workers being killed, and the console cuts straight to a fresh `[EVE-BOOT]`/GRUB sequence with no panic, oops, or softlockup text in between — an external hard reset, not a captured kernel crash (confirmed: `/persist/kcrashes` doesn't exist on the device). This matches the harness's reboot-count checkpoints exactly: the device went `ONLINE → SUSPECT` at 03:21:28 (detection lag after the crash), came back `ONLINE` at 03:28:12 with `restartCounter 0→1` and `lastRebootReason: "Unknown reboot reason - power failure or crash"` at 03:28:11, which pushed the observed-reboot count to 2 against the test's expected baseline of 1 once its own deliberate power-cycle later raised the count further.

This is a known, recurring issue per `live-ledger.md`: the identical chronic mdev/udev-coldplug OOM-killer storm was first flagged 2026-12-03 (run #93) as usually-benign background noise, and has repeatedly been confirmed to turn fatal with this exact "Unknown reboot reason - power failure or crash" signature against `TestClusterPVCRedownload` specifically on 2026-12-05 and 2026-12-18 (run #160), plus against other tests on 2026-12-04 and 2026-12-14. Tonight's occurrence is a further recurrence of that same long-standing, unfixed boot-time OOM issue, not a new regression. It does not share a root cause with this run's other already-investigated failures (`TestDNIDandBackupDNID`'s silent VM-freeze and `TestVMAppPurgeDuringFailover`'s zedkube/zedmanager deadlock) — different device, different mechanism (early-boot OOM exhaustion vs. mid-run freeze vs. application-level deadlock).

### TestNodeClusterSuite: failure analysis

#### TestThreeNodesPortScan

##### Failure

```
timed out waiting for apps/NIs to be removed from device "edge-dev1" (apps: 1, NIs: 1)
```

##### Claude's conclusion

###### Root cause

Live evidence on `edge-dev1` shows `domainmgr`'s app teardown stalled on a Kubernetes API hiccup, not a permanently stuck app. At 01:51:51 `nim`'s DPC reconciler deleted the K3s-related iptables CONNMARK rules (API server :6443, etcd :2379-2381, flannel VxLAN, longhorn ports) as part of this test's port-config change. ~36s later, at 01:52:19, `domainmgr`'s `waitForDomainGone` call to the kubevirt API (`https://127.0.0.1:6443/.../virtualmachineinstancereplicasets/...`) hit `context deadline exceeded`, and `edge-dev1` flipped to `NotReady` (`status 3`) from 01:52:27 until 01:53:37 (confirmed by `zedkube.getKubeNodeInfo`, repeated "apiserver not ready" errors from `zedkube`/`zedbox`/leader-election at 01:52:42-01:53:00). `domainmgr` finally logged `failed to cleanup domain ... VMI still available` at 01:53:45 and completed the NI/app teardown by 01:53:53-56 — only ~6-9 seconds after the evetest harness's 2-minute wait expired at 01:53:47. Current state confirms this was a transient blip, not a real hang: `AppInstanceStatus`/`NetworkInstanceStatus` directories on the device are now empty and no VMI/VM/pod remains.

This looks like a knock-on effect of this test's own network/port reconfiguration transiently disrupting the local apiserver's reachability during cleanup — a timing/flakiness issue rather than a stuck app. It doesn't match any prior `TestThreeNodesPortScan`/`TestNodeClusterSuite` entry in the ledger (the ledger's closest hits are unrelated: `TestPortScanSuite/TestExternalPortScanKubevirt`'s resource-starvation failure and the separate `zedkube`/`zedmanager` failover-designation deadlock), so this appears to be a new/first-occurrence failure signature, not a known recurring one. The broker host is currently only moderately loaded (32% CPU, 77% VM memory assigned), which doesn't rule out a brief control-plane hiccup but doesn't point to gross resource starvation either.
#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev3": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

###### Root cause

Live evidence on `edge-dev3` confirms a hard reboot, not a stuck test: `evetest eve info` shows `restartCounter:1`, `lastRebootReason:"Unknown reboot reason - power failure or crash"` at `2026-12-19T02:48:02Z`, and `uptime` on the device (8 min at 02:56) matches a fresh boot at ~02:48 — well after the device's initial 02:28 first-boot. The console output for that boot shows the chronic early-boot mdev/udev-coldplug OOM-killer storm (hundreds of `Out of memory: Killed process ... (mdev)`/`(udevd)` lines from kernel uptime ~120s to ~210s) followed directly by a fresh GRUB boot — no panic/oops text — i.e. an external hard reset with no kernel panic, exactly like the mechanism already documented. `gotest.json` shows the test itself passed its functional checkpoints (`app-is-running`, `tie-breaker-placement-verified`) before failing only at `Close()`'s reboot-count check, matching the same "everything worked, but the harness flagged the reboot" pattern. `evetest broker status` shows the host moderately loaded (8% CPU, 0 swap, 69% memory assigned), ruling out host-level resource starvation as the trigger.

This is a known, recurring issue for this exact test per `live-ledger.md`: the identical signature (OOM-killer storm → unexplained hard reset, no panic/kcrash) was first seen for `TestTieBreakerCluster` on 2026-12-07 (run #113, then on `edge-dev1`), distinct from a separate kernel-panic/softlockup variant of this same test logged on 2026-12-08. This is the same long-standing, unfixed early-boot OOM bug recurring again tonight (now on `edge-dev3`), not a new regression. It does not share a root cause with this run's earlier investigated failure (`TestThreeNodesPortScan`'s K8s-apiserver-reachability teardown timing issue) — those are unrelated subsystems.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.001005781s (excluding download) waiting for app "3ae2a65e-fc46-4bf5-9f9c-8a3fd3f960c8" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: BOOTING)
```

##### Claude's conclusion

This failure matches a very well-documented, long-recurring pattern for `TestEVEUpgradeKubevirtToKubevirt`, first seen 2026-11-19 and recurring repeatedly since (including last night, 2026-12-18 run #160, and many nights before that).

**Root cause:** the kubevirt/CDI/longhorn stack doesn't reliably finish converging within the test's fixed 10-minute "excluding download" budget. Live evidence confirms this is pure budget exhaustion, not a deadlock: the app actually reached `RUNNING` at 01:51:34 — only ~18-30s after the 10-minute deadline fired — and is now healthy (`virt-launcher-upgrade-test-app-3ae2a-07nlnp` pod `3/3 Running`, kubevirt VMI active with real CPU/memory metrics). The budget was consumed almost entirely by two earlier phases: the app sat in `INITIAL` for 5m21s (01:41:08→01:46:29) and then `CREATING_VOLUME` for another 4m05s (01:46:48→01:50:53), leaving only seconds for `BOOTING` to finish. `kubectl get pods -A` shows why: CDI, kubevirt, and longhorn-system pods (csi-attacher/provisioner/resizer/snapshotter, virt-controller, virt-operator, cdi-deployment/operator) all show 1-2 restarts within the last 5-7 minutes — the classic first-boot/post-reboot churn of this stack competing with the app's own volume provisioning, matching the exact mechanism the ledger has recorded for this test since 2026-11-19 (varying specific bottleneck each night: webhook unreachable, longhorn/CSI convergence, CDI-uploadproxy 503s). Broker host is healthy (37% CPU, no swap, 78% VM memory across 83 VMs), so this isn't broker-wide overload. This does not share its root cause with the previous (run #160) `TestEVEUpgradeKubevirtToKubevirt` failure, which was attributed to a genuine `doUpdateVol`/PVC-adoption code bug permanently stuck in `CREATING_VOLUME` — tonight's volume did complete, just slowly, so it's the older, well-known timing-margin issue, not that newer suspected code defect recurring.

## [2026-12-18 -- 17.0.2-rc2 (run #160)](https://github.com/lf-edge/eve/actions/runs/50197327423)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/160/)

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker is healthy (17% CPU, no swap, 69% of host memory assigned) — ruling out infra/resource contention.

###### Root cause

**Known, recurring `zedkube`/`zedmanager` failover-designation deadlock** — this is the same bug the ledger has documented repeatedly for `TestVMAppPurgeDuringFailover` (first identified 2026-11-15/2026-11-19, recurring on nearly every nightly run since, most recently the previous night, 2026-12-17/run #155). Tonight's run is a byte-for-byte match of the same failure signature, not a new issue.

Live timeline reconstructed from `gotest.json` + live `zedbox` logs on `edge-dev2`:
- App `failover-purge-app` (`409c2ce2-...`) deployed and ran on `edge-dev1` at 02:27:03; `edge-dev1` was then powered off at 02:27:05 to force the failover (as the test intends).
- A replacement VMI (`...-07x2m5`) was correctly scheduled and became `RUNNING`/ready on `edge-dev2` at 02:34:41 — the failover itself worked.
- The test's purge was issued at 02:34:59, and the `Eventually` wait (`purge_during_failover_test.go:169`) then polled for 900s for exactly one VMIRS to reappear, finding none (`found []`), matching the reported failure.
- Live right now (02:50–02:51, well past the timeout), `zedkube`'s `checkAppsStatus` on `edge-dev2` is still looping every few seconds reporting `AppUUID:409c2ce2-... IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, with `zedmanager.getKubeAppActivateStatus` continuously logging "not designated" and `publishAppInstanceStatus ... suppressed` — the app is permanently stuck `HALTED` and never gets a domain config handed to `domainmgr`, so no new VMIRS is ever created. This is exactly the deadlock mechanism documented in the ledger.
- This failure doesn't share its root cause with anything else currently paused in this run (this is an independent `TestNodeClusterResilienceSuite` test failure, unrelated to the other suites' separate investigations in the ledger from prior nights).

No PR diff was supplied for this investigation, so no relatedness verdict is given.

### TestNodeClusterSuite: failure analysis

#### TestSingleNodeCluster

##### Failure

```
app "bcbef89f-260e-47a9-a5e2-87785ee94785" (container-app) on device "edge-dev" download stalled at 47% for more than 5m0s
```

##### Claude's conclusion

No prior "download stalled" entries exist in the ledger — this failure signature is new. I have enough evidence to write the root cause.

###### Root cause

`edge-dev` suffered an unplanned device reboot mid-test at `01:19:14` ("Reboot reason: UNKNOWN: reboot reason - power failure or crash"), with the console confirming the familiar early-boot mdev/udev-coldplug OOM-killer storm (uptime ~12-34s, repeatedly killing `udevd`/`udevadm`/`rc.init` for memory) — this is the exact known/recurring kernel boot-race issue first flagged in `live-ledger.md` on 2026-12-03 (run #93) and seen since, just manifesting here against a download instead of a cluster-join. Before the reboot, the container image pull for `container-app`'s large (29MB) layer blob `e51aee9c82e...` had already stalled at a fixed byte offset (`5262798/29763253`, unchanging from `01:17:03`–`01:17:15`) following a transient registry `500 Internal Server Error` on the manifest fetch at `01:16:16` — so the pull was already wedged before the crash. After the reboot, `volumemgr`/`downloader` dutifully recreated the `DownloaderConfig` and transitioned the blob to `DOWNLOADING` at `01:20:37`, but the actual fetch path (`oci syncOp`/`PullBlob`, which logged for every other blob in the original attempt) was never invoked again for this blob — no further "oci syncOp" or "PullBlob" log line appears for it afterward, leaving it permanently stuck at 0 bytes/no progress, which is what evetest's 5-minute stall detector caught. This does not match any prior ledger entry (no previous "download stalled" signature for `TestSingleNodeCluster` or elsewhere), so the specific "downloader never resumes the in-flight blob fetch after an agent/device restart" mechanism appears to be new, though it rides on top of the long-known OOM-killer boot-crash pattern. `evetest broker status` shows the host moderately loaded (34% CPU, load 29/96 cores, no swap, 80% VM memory assigned) — not obviously overloaded, so infra contention doesn't look like the primary driver, though it can't be ruled out as a contributor to the original pre-reboot stall.
#### TestMgmtProxy

##### Failure

```

wait for the raw container pod to become Ready
Unexpected error:
    <*fmt.wrapError | 0x2682bc764ca0>: 
    failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time="2026-12-18T02:36:28Z" level=warning msg="DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2."
    )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time=\"2026-12-18T02:36:28Z\" level=warning msg=\"DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2.\"\n)",
        err: <*fmt.wrapError | 0x2682bc764c80>{
            msg: "SSH command on 172.20.20.226:22: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
occurred
```

##### Claude's conclusion

This matches the exact known recurring signature confirmed live. This is the same mechanism already recorded multiple times in the ledger (including earlier tonight at line 164 for this very run). No need to check broker status further since the root cause is clearly confirmed and matches the known pattern exactly.

###### Root cause

`TestMgmtProxy` failed because its test pod's image `milan4zededa/evetest-ubuntu-ctr:1.2` cannot be pulled from Docker Hub — live `kubectl describe pod mgmtproxy-test-container -n default` on `edge-dev1` shows it stuck in `ImagePullBackOff`/`ErrImagePull` with `pull access denied ... insufficient_scope: authorization failed` (5 failed pull attempts over 3m20s), confirmed just now. This never lets the pod become Ready, driving the test's readiness-wait timeout; the SSH command polling for pod readiness then hit its own context deadline, producing the outward "SSH ... context deadline exceeded" error, which is just a secondary symptom of the real Docker Hub auth/registry failure.

This is a known, recurring issue per `live-ledger.md` — the identical `TestMgmtProxy` failure with the same image and `insufficient_scope: authorization failed` message appeared earlier in this very run (line 164), and before that on 2026-12-16 (run #150) and 2026-12-15 (run #145). It is also the same root cause as the earlier `TestMgmtProxy` failure already recorded in this run's `live-investigation.md`. This is an ongoing Docker Hub auth/registry problem with the `milan4zededa/evetest-ubuntu-ctr` image spanning at least several consecutive nights, not a new EVE regression.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```

sync after write failed
Expected
    <*fmt.wrapError | 0x249ad7d88ae0>: 
    failed to execute script over SSH for EVE device edge-dev: SSH command on 172.20.20.123:22: context deadline exceeded (stderr: )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev: SSH command on 172.20.20.123:22: context deadline exceeded (stderr: )",
        err: <*fmt.wrapError | 0x249ad7d88ac0>{
            msg: "SSH command on 172.20.20.123:22: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
to be nil
```

##### Claude's conclusion

###### Root cause

Live evidence shows the exact same resource-starvation pattern this test is known for under `HV=k`: `edge-dev`'s own load average is 14–17 on a 4-vCPU VM (`uptime`: `load average: 14.56, 15.85, 8.68`, only 12 minutes after boot), and `kubectl get pods -A` shows the longhorn CSI stack (csi-attacher/provisioner/resizer/snapshotter) each already restarted 2–3 times and `virt-handler` still `0/1 Running`, all from the simultaneous first-boot bring-up of kubevirt+CDI+longhorn competing with the test's own heavy `dd`/`fstrim` zvol I/O on a single 4vCPU/8GB VM. This also explains why `WaitForClusterNodeIsReady` itself took ~9 minutes (01:42:46→01:51:45) before the test could even start writing data — the test then hit CPU/I/O-starved scheduling so severe that a simple `eve exec pillar sync` over SSH couldn't complete within its 30s context deadline (no `hung_task`/disk-stall kernel warnings were found, consistent with this being CPU-scheduling starvation rather than an actual I/O hang).

This is a known, recurring issue for this exact test: the ledger documents the identical "zvol-trim I/O + k3s/kine/etcd writes + simultaneous kubevirt/CDI/longhorn first-boot on a 4vCPU/8GB VM" mechanism for `TestVaultZvolTrimReclaimsBlocks`, first recorded 2026-11-18 (run #24) and recurring on 2026-11-19, 2026-11-22, and again as recently as the previous night (2026-12-17, run #155). Tonight's specific failure point (an SSH-level `sync` timeout mid-write rather than the earlier `WaitForClusterNodeIsReady`/fstrim-underreclaim manifestations) is a new symptom of the same underlying, unfixed resource-contention problem, not a distinct bug. The broker host itself (`pve-kratos`) is only moderately loaded overall (21% CPU, no swap), so this is contention local to the test's own 4vCPU/8GB device VM, not broker-wide infra pressure.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000394483s (excluding download) waiting for app "d6c09f41-2f17-4cfa-8b74-84e11c6c0c15" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Evidence matches the pattern exactly: `manifestsDescImg` fired at 01:35:33 for both `acl-app-1-root` and `acl-app-2-root` content trees and never logged a completion, leaving both `VolumeStatus` entries wedged at `State:101` (RESOLVING_TAG) since `01:35:33/34` — still stuck as of device time 01:41:08. `zedbox` (pid 2949) is alive, not watchdog-tripped, confirming a wedged goroutine rather than a crash. Broker host is healthy (24% CPU, no swap, 76% VM memory), ruling out infra contention.

This is the same known, long-recurring `downloader`/`ociutil.manifestsDescImg` tag-resolve hang (missing HTTP context/timeout on the registry resolve call) documented repeatedly in `live-ledger.md` for this exact test — first seen 2026-11-15, recurring 2026-12-01, 2026-12-11, and as recently as last night (2026-12-17). It does not share a root cause with any other failure in this run (no other suite failures were reported). This is a continuation of the same unfixed bug, not a new regression.
#### TestSwitchNIPortConfigRace

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-18 02:01:00.749095322 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The device genuinely stalled reporting config-version-1 confirmation back to Adam, and the live evidence shows why: at 02:01:03 zedagent received and applied the new DPC containing the test's `multiswitch-ports`-labeled `eth1`/`eth2` at **lower cost (0)** than mgmt port `eth0` (cost 5), triggering `nim`'s "DPC verify: Restarting verification, reason: new DPC" at 02:01:04 and a `dhcpcd --release eth2` as part of that churn. Zedagent then attempted its periodic metrics POST (which carries `LastProcessedConfig`) via `eth2` with source IP `10.53.20.62` (the `multiswitch-ports`/multiport-network subnet, not mgmt), and that attempt hung for the full configured 120s client timeout before failing at 02:03:03 with `context deadline exceeded` — well past the test's wait window (which gave up and paused at 02:03:03). Device logs also show `eth0` itself briefly reporting "no DNS server available" from 02:01:11–02:01:15 during the same DPC churn, and `zedbox` (pid 2949) stayed alive throughout (no crash/reboot), consistent with a transient connectivity stall rather than an agent failure.

This is the same known, recurring failure class already logged multiple times in `live-ledger.md` — zedagent's single-threaded deferred-send/metrics path picking a stale or just-reconfigured interface during DPC/port churn and burning the full 120s HTTP timeout before falling back, landing on top of the test's fixed wait window (seen for `TestActiveBackupBond` on 2026-12-15, `TestApplicationNTPConfig` on 2026-12-14, and the generic pattern traced back to `TestLACPBond`). There is no prior ledger entry for this exact test (`TestSwitchNIPortConfigRace`) with this specific "config confirm timeout" signature, so this is a new occurrence of that known bug class in a test whose entire purpose (racing port-cost/label changes) makes it especially prone to triggering it. It does **not** share a root cause with the earlier `TestSwitchNetInstanceACLsWithFlowLog` failure in this same run (that was an unrelated `downloader`/`ociutil.manifestsDescImg` tag-resolve hang during image pulls).
#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000385771s (excluding download) waiting for app "641be025-7e17-4a50-bb19-f04ee813130b" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host looks reasonably healthy (32% CPU, no swap, 74% VM memory assigned) — nothing pointing to infra contention.

Root cause: both `app-1-image` and `app-2-image` content trees (tag ref `lfedge/evetest-ubuntu-ctr:1.2`, which contains a `/`) are permanently stuck at `State:101` (RESOLVING_TAG) with empty `ContentSha256`. Device logs show `volumemgr`'s `MaybeAddResolveConfig` firing and logging "Done" at 02:16:27 for both, but `/run/volumemgr/ResolveConfig/` is completely empty and `/run/downloader/ResolveStatus/` holds only a stale `restarted` marker — the resolve request never reaches the downloader. `zedbox` (pid 2906) is alive and not watchdog-tripped, confirming a wedged goroutine rather than a crash. The broker host (32% CPU, no swap, 74% VM memory) shows no sign of infra contention.

This is the identical bug investigated earlier in this same suite run (`live-investigation.md`'s `TestSwitchNetInstanceACLsWithFlowLog` entry) and is a long-standing, recurring issue per `live-ledger.md`: the downloader's OCI tag-resolve path (`resolveconfig.go`/`resolveimg.go`/`syncop.go`) still has no `context` import or deadline on the registry resolve call, so a silently-dropped or wedged resolve leaves the content tree stuck in `RESOLVING_TAG` forever. This exact signature was first attributed to this bug on 2026-11-15, and has recurred repeatedly since (2026-11-17, 2026-11-23, 2026-11-26/27, 2026-11-28, 2026-12-01), specifically for this same test `TestSwitchNIDeletedWithAppsAttached` at least twice before (2026-11-17, 2026-11-23). Tonight's failure is simply another occurrence of this same known, unfixed bug, not a new regression.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.055147503s (excluding download) waiting for app "4a4809ef-325f-4c0d-b811-002df174194f" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

I have enough evidence to conclude. This is a currently-running, paused test (no PR diff was supplied for this investigation), so I'll give the root-cause summary without a RELATED line.

**Root cause:** `upgrade-test-app`'s volume (`dc8c6f61-...`) is permanently deadlocked in `CREATING_VOLUME`/`SubState:Initial` (confirmed live via the raw `VolumeStatus` JSON), not just slow. After the post-baseos-upgrade reboot, volumemgr's content tree for the app image was accepted via the new cluster-PVC fast path and set to `REMOTELOADED` at 01:54:32, then `tryAdoptExistingClusterPVC` adopted the pre-existing Longhorn PVC and moved `VolumeStatus.State` to `CREATING_VOLUME` at 01:54:34, kicking off an async `PrepareVolume`/`WaitForLonghornReady` worker job — which live logs confirm actually **succeeded** at 01:55:09 ("Longhorn is ready on node edge-dev"). But `doUpdateVol` (`pkg/pillar/cmd/volumemgr/updatestatus.go:783-797`) has an unconditional `return changed, false` whenever the content tree's state is `REMOTELOADED`, regardless of whether the volume itself has already advanced to `CREATING_VOLUME` — so every subsequent call short-circuits before ever reaching the sub-state-advancing code at line 887+ that would pop the prepare-worker's result and progress `SubState` from `Initial` → `Preparing` → `PrepareDone` → `Created`. The prepared-worker's result is simply never consumed, so the volume (and therefore the app and its kubevirt VMI, which `kubectl get vmi,vm` confirms were never created) is permanently stuck, not just slow to converge — this will reproduce deterministically on every post-reboot PVC adoption of this kind, not only occasionally.

This is a genuine code bug in the recently-added cluster-PVC-adoption fast path (commit `5513e0ff9`, "volumemgr: accept a cluster PVC instead of re-downloading its source", merged 2026-11-24, with later related commits through `a3b12c5de`), not the previously-documented "slow kubevirt/CDI/longhorn convergence" issue that this test has shown since 2026-11-19 — I searched the ledger for this mechanism (`PrepareVolume: waiting for Longhorn`, `tryAdoptExistingClusterPVC`, `adopting instead of waiting on ContentTree`) and found no prior match, so this is a new, not-previously-recorded failure mode for this test, introduced by that recent PVC-adoption feature rather than resource/timing contention (broker host is healthy: 28% CPU, no swap, 77% VM memory assigned).

## [2026-12-17 -- 17.0.2-rc2 (run #155)](https://github.com/lf-edge/eve/actions/runs/49946571466)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/155/)

### TestAppsSuite: failure analysis

#### TestWorkerPoolSaturation

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 53): timed out waiting for LastProcessedConfig >= 2026-12-17 01:46:21.083737957 +0000 UTC
```

##### Claude's conclusion

Host is healthy (43% CPU, no swap, 78% VM memory assigned), ruling out infra contention. This is clearly an application-level crash, not environment-driven. I have enough evidence now.

###### Root cause

`TestWorkerPoolSaturation`'s target device (`edge-dev`) crashed its `zedbox` process mid-test, causing the config-version-53 confirmation timeout reported by evetest. Live device logs show `panic: send on closed channel` in `pillar` at `01:46:23.783`, immediately followed by the watchdog repeatedly failing to find `/run/zedbox.pid` ("No such process") starting `01:46:45`, timing out its 61s retry at `01:47:26`, and forcing a device reboot (console-output: "Rebooting EVE. Reason: panic: send on closed channel..."). The device's `lastRebootReason`/boot time confirm this was a genuine first-and-only reboot during the run, not a pre-existing instability. Post-reboot logs show the test's `pool-app-0..5` apps hitting bursts of `CAS ingest deferred: Would exceed maxWorkers of 1` — exactly the concurrent resolve/content-tree stress `TestWorkerPoolSaturation` creates by shrinking `volumemgr.worker.pool.size` to 1 — matching the trigger pattern already diagnosed for this panic. `evetest broker status` shows the host healthy (43% CPU, no swap, 78% VM memory assigned), ruling out infra/resource contention.

This is a known, recurring issue: this exact panic signature (`panic: send on closed channel` in `downloader.objectMetadata.func1()`, a send-after-close race between `resolveHandler.delete()` closing `receiveChan` and a still-running `sendMetaDataRequest` goroutine sending on it) was first documented in the ledger on 2026-12-14 (run #140) against this same test, `TestWorkerPoolSaturation`, with the identical mechanism and even the identical downstream symptom (the config-confirm timeout). This is a repeat of that same unfixed downloader race, not a new regression — no PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestVMAppPurgeReplacesVMIRS

##### Failure

```
Device "edge-dev": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

This confirms exactly the same mechanism documented in the ledger from run #140 (2026-12-14): `purge_replaces_vmirs_test.go:88` skips because `HYPERVISOR is kvm`, then its deferred `evetest.Close()` → `checkRebootCounts` fires against the shared `edge-dev` device and fails on the stale reboot counter.

No need for further live SSH/broker checks — this is a pure test-harness artifact, not a new device issue.

Root cause: `TestVMAppPurgeReplacesVMIRS` skips immediately (`purge_replaces_vmirs_test.go:88`: "HYPERVISOR is kvm: this test asserts on VMIRS objects and PVCs, which only exist on kubevirt") before calling `evetest.Setup()`, so it never gets its own device. Its deferred `evetest.Close()` still runs `checkRebootCounts` against the suite's shared `edge-dev` device, which already incremented its reboot counter from the immediately-preceding `TestWorkerPoolSaturation` crash (the `panic: send on closed channel` / downloader `resolveHandler` race documented in `live-investigation.md`, reboot at 01:45:08). So this failure is not a new bug — it's the same root cause as `TestWorkerPoolSaturation`'s failure in this same run, just surfaced a second time because the KVM-skip path checks reboot counts on a device it doesn't own. This exact failure mode (`TestVMAppPurgeReplacesVMIRS` inheriting a prior test's reboot count due to the KVM-skip-before-own-device pattern) is a known, recurring issue, first recorded in the ledger on 2026-12-14 (run #140), immediately following the same `TestWorkerPoolSaturation` downloader-race crash as tonight.

### TestDeviceConnectivitySuite: failure analysis

#### TestDeviceIPv6Connectivity

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: DPC LastSucceeded has advanced
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"CLRRTPHO"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"[fd23:131b:6500::1]:53"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd9"}  storageList:{device:"nbd11"}  storageList:{device:"nbd15"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd6"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd0"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd5"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd7"}  bootTime:{seconds:1797474847}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"17.0.2-rc2-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"327eadac-6a46-42c0-9e95-f093780428af"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-17T02:34:44.357959368Z"  lastRebootTime:{seconds:1797474884  nanos:357959368}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797474961  nanos:381401207}  lastSucceeded:{seconds:1797474967  nanos:727823595}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"fd3f:89fd:78c5::/64"  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"fd3f:89fd:78c5:0:ca79:d28:10f1:79af"  IPAddrs:"fe80::cf55:cb00:4741:b4a"  defaultRouters:"fe80::883a:42ff:feb6:25f7"  dns:{DNSservers:"fd23:131b:6500::1"}  up:true  err:{timestamp:{seconds:1797474967  nanos:727686133}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"24ea1f0c-d290-49c2-9b83-6821c898c799"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797474961  nanos:381401207}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797474952  nanos:714870669}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xd2{?\x162\xf5\xee\xb3\niv\xa3\xa8Dk\xcaD\x8e!V\xb6o\x0f\xeb\xaar\xf9\x15uP\xb9\xb3"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1797474962  nanos:386492394}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Host is healthy (21% CPU, no swap, 70% VM memory assigned), ruling out infra/resource contention.

**Root cause:** This is the exact same timing race already documented in `live-ledger.md` for this same test. Live evidence: `nim`'s DPC record (`/persist/status/nim/DevicePortConfigList/global.json`) shows `LastFailed: 2026-12-17T02:36:06.39Z` followed by the next successful retest at `LastSucceeded: 2026-12-17T02:41:07.98Z` — a gap of ~301.6s — while the test's own `Eventually` wait (`evetest/tests/networking/ipv6_test.go:120`, `timeout := 5*time.Minute`) reported "Timed out after 300.001s" at `02:41:15.49`. The device's real DPC advance landed essentially right at (and effectively inside) the test's fixed 300s budget, because NIM's default `NetworkTestInterval` (`pkg/pillar/types/global.go:1226`, `5*MinuteInSec`) is identical to the test's timeout — any normal scheduling jitter is enough for the real success to arrive a few seconds too late for the harness to observe it in time. The device itself is otherwise healthy and online, confirming this isn't a connectivity regression.

This is a known, recurring issue — the ledger's 2026-11-20 entry for this exact test (`TestDeviceIPv6Connectivity`) documents the identical mechanism (NIM's `NetworkTestInterval` racing the test's equal-length `Eventually` timeout), and a 2026-12-15 `TestLACPBond` entry calls out the same general pattern recurring across different tests/intervals. It does not share a root cause with any other failure in progress on this broker right now (`TestTieBreakerCluster`, `TestVMAppPurgeDuringFailover` are unrelated subsystems).

### TestKubeRegistrationSuite: failure analysis

#### TestKubeRegistrationClusterSetup

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "native-k8s-cluster" (device "edge-dev3")
```

##### Claude's conclusion

###### Root cause

Live inspection shows `edge-dev2` never joined the `native-k8s-cluster` k3s cluster at all: `kubectl get nodes` on the bootstrap server `edge-dev1` lists only `edge-dev1` and `edge-dev3` as `Ready control-plane`, and `edge-dev2`'s own `kube-init` log shows it fell back to `single-node config for edge-dev2: node-name only` at 01:11:12 because `zedkube` repeatedly failed to decrypt the `EdgeNodeClusterConfig`'s cluster token (`publishKubeConfigStatus: failed to decrypt cluster token: ... Controller/Edge Node Certificate get fail`, 01:10:42–01:11:25) — it never produced the `EdgeNodeClusterStatus` that `edge-dev1`/`edge-dev3` both got (their logs show `EdgeNodeClusterStatus found ... cluster transition`). `edge-dev2`'s console output then shows the chronic mdev/udev-coldplug OOM-killer storm at boot uptime ~25s, and `nodeagent` logs an unexplained hard reset ("Unknown reboot reason - power failure or crash") at 01:27:48; after rebooting, `edge-dev2` still never received a valid cluster-join signal and stayed isolated, which is exactly the suite's "waiting for cluster nodes to become ready" timeout (surfaced against `edge-dev3` in the harness message, but the actually-missing node is `edge-dev2`).

This is a known, recurring issue per `live-ledger.md`: the identical mdev/udev-coldplug OOM-killer storm with the identical "Unknown reboot reason - power failure or crash" signature during cluster-ready waits was first flagged as usually-benign on 2026-12-03 (run #93) and confirmed to cause this exact failure pattern on 2026-12-04 (`TestKubeRegistrationClusterSetup`) and 2026-12-05 (`TestClusterPVCRedownload`), recurring since. It's distinct from the *other* prior occurrence of this exact test/cluster-name failure (2026-12-12, run #129), which was instead root-caused to a `cdi-controller` exec-format-error — tonight `cdi` pods are healthy/Running, so that's ruled out. `evetest broker status` shows the host moderately loaded (80% of memory assigned to 88/93 VMs, no swap), consistent with but not alone explaining the early-boot OOM contention. No PR diff was given for this investigation.
#### TestKubeRegistrationAddNode

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationAddNode builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This is a direct cascade failure, not a new independent bug: `addnode_test.go:80`'s `requireKubeRegCluster` helper fatals with "No cluster was set up" because `TestKubeRegistrationAddNode` is explicitly guarded to only run if its prerequisite `TestKubeRegistrationClusterSetup` succeeded first in the same suite — and that setup test already failed earlier in this same run (timed out waiting for cluster nodes to become ready, root-caused to `edge-dev2` never joining the k3s cluster after a decrypt failure plus an mdev/udev-coldplug OOM-killer storm at boot, per `live-investigation.md`).

So this failure shares the exact same root cause as the earlier `TestKubeRegistrationClusterSetup` failure in this run — it's a guaranteed downstream consequence, not a separate bug. Per the ledger, the underlying OOM-killer/reboot pattern behind the cluster-setup failure is a known, recurring issue dating back to 2026-12-03 (run #93), recurring on 2026-12-04, 2026-12-05, and other nights since. No PR diff was provided, so no RELATED line.
#### TestKubeRegistrationLonghornDisks

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationLonghornDisks builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This confirms the same gated test cascade: `TestKubeRegistrationLonghornDisks` is still blocked by the same unresolved cluster state as before (devices still `BOOTING`, since they never formed the cluster).

**Root cause:** `TestKubeRegistrationLonghornDisks` fails for a purely mechanical reason — like `TestKubeRegistrationAddNode` before it, it is gated by `requireKubeRegCluster` and hard-fails with "No cluster was set up" whenever the prerequisite `TestKubeRegistrationClusterSetup` didn't succeed earlier in the same suite run. It is not an independent bug; it shares the exact same root cause already documented in `live-investigation.md` for this run: `edge-dev2` never joined the `native-k8s-cluster` k3s cluster because `zedkube` repeatedly failed to decrypt the `EdgeNodeClusterConfig` cluster token, combined with a chronic mdev/udev-coldplug OOM-killer storm at boot and an unexplained hard reset on `edge-dev2`. `evetest status` confirms the devices are still stuck in `BOOTING` state, consistent with the cluster never having formed. Per `live-ledger.md`, this underlying OOM-killer/reboot pattern is a known, recurring issue first flagged 2026-12-03 (run #93) and recurring on multiple nights since (distinct from the unrelated `cdi-controller` exec-format-error root cause seen on 2026-12-12/run #150). No PR diff was provided for this investigation.
#### TestKubeRegistrationManifestUpdate

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationManifestUpdate builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This is the same guaranteed cascade pattern as the two earlier failures already documented in `live-investigation.md` for this run: `TestKubeRegistrationManifestUpdate` is also gated by `requireKubeRegCluster` and fails identically with "No cluster was set up" whenever `TestKubeRegistrationClusterSetup` didn't succeed earlier in the suite — which it didn't, in this very run.

**Root cause:** Same as the prior two cascade failures — this is not an independent bug, just another test in the suite that short-circuits because `TestKubeRegistrationClusterSetup` failed. That original failure was root-caused to `edge-dev2` never joining the `native-k8s-cluster` k3s cluster (a `zedkube` cluster-token decrypt failure combined with a chronic mdev/udev-coldplug OOM-killer storm and an unexplained hard reset on `edge-dev2`). Per `live-ledger.md`, that underlying OOM-killer/reboot pattern is a known, recurring issue first flagged 2026-12-03 (run #93) and recurring across multiple nights since. No PR diff was provided for this investigation, so no RELATED line is given.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker is healthy (11% CPU, no swap, 69% of host memory assigned) — ruling out infra/resource contention.

I have enough evidence to conclude.

**Root cause:** This is the same long-standing `zedkube`/`zedmanager` failover-designation deadlock documented repeatedly in `live-ledger.md` for `TestVMAppPurgeDuringFailover` (first identified 2026-11-15/2026-11-19, recurring on nearly every nightly run since, most recently the night before this one, 2026-12-16). Live evidence on `edge-dev3` matches exactly: `edge-dev1` is `NotReady` (deliberately powered off to force failover) while `edge-dev2`/`edge-dev3` are `Ready`; `kubectl get vmirs,vmi,pods -n eve-kube-app` returns "No resources found", matching the test's "found []" assertion; and `zedbox` logs show `zedkube.checkAppsStatus` permanently reporting app `0cd4392e-36d0-4450-bd92-6cea8aefe422` ("failover-purge-app") as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, with `zedmanager.getKubeAppActivateStatus` continuously logging "not designated" and `publishAppInstanceStatus` logging "suppressed", still looping unchanged seconds apart well past the 900s timeout — so no domain config is ever handed to `domainmgr` and no VMIRS is ever created. The broker is healthy (11% CPU, no swap, 69% VM-memory assigned), ruling out infra/resource contention. This is a known, unfixed, recurring bug, not a new regression — no PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestClusterPVCRedownload

##### Failure

```

volumemgr published a DownloaderConfig for vm1's image despite its PVC being complete
Expected
    <string>: 6e2e6fe0572b6632527f268d3659e8fccebda4e1ee470fafe2c4d7b85b6a4df6
not to equal
    <string>: 6e2e6fe0572b6632527f268d3659e8fccebda4e1ee470fafe2c4d7b85b6a4df6
```

##### Claude's conclusion

**Root cause:** Live evidence on `edge-dev1` shows a genuine race in volumemgr's "accept content tree from existing PVCs" logic (`pkg/pillar/cmd/volumemgr/acceptclustercontenttree.go` / `updatestatus.go`), not an environment issue. After vm1's reactivation power-cycle, its `ContentTreeStatus` (96e4611a…) was recreated at `INITIAL`; `contentTreeSatisfiedByPVCs` first reported "no local volumes reference this content tree" (the volume linkage hadn't caught up yet), so volumemgr proceeded down the normal path and called `AddOrRefcountDownloaderConfig` for image sha `6e2e6fe0…` at 03:52:18.571, setting `blob.HasDownloaderRef=true`. Only ~2.4s later, the very next `doUpdateContentTree` pass re-evaluated the same check, now found the PVC already Bound/complete, and called `acceptContentTreeFromPVCs` → `status.State = REMOTELOADED`. But that cleanup path calls `RemoveAllBlobsFromContentTreeStatus`→`RemoveRefFromBlobStatus`, which only decrements the generic `BlobStatus.RefCount` — it never calls `MaybeRemoveDownloaderConfig` or clears `blob.HasDownloaderRef`, unlike the normal successful-download completion path (`updatestatus.go:533-535`, which explicitly does both). The result, confirmed live: `ContentTreeStatus` for vm1's image correctly shows `State: REMOTELOADED`, but the `DownloaderConfig` for that same sha256 is still published with `RefCount:1`, exactly what the test's final assertion checks for and fails on. This is a real, narrow bug in the PVC-redownload-avoidance fix's race-cleanup path, not infra flakiness (broker/device state is otherwise healthy) or a repeat of the earlier `TestVMAppPurgeDuringFailover` zedkube/zedmanager deadlock investigated in this run — different subsystem, different mechanism. It also does not match any of this run's `live-ledger.md` history for `TestClusterPVCRedownload`, whose prior failures were all reboot-count mismatches from boot-time OOM storms or an IOMMU/virtio-net kernel panic — this is the first time this specific `DownloaderConfig`-leak assertion has failed for this test.

### TestNodeClusterSuite: failure analysis

#### TestMgmtProxy

##### Failure

```

wait for the raw container pod to become Ready
Unexpected error:
    <*fmt.wrapError | 0x220f7f3ff680>: 
    failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time="2026-12-17T02:16:29Z" level=warning msg="DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2."
    )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time=\"2026-12-17T02:16:29Z\" level=warning msg=\"DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2.\"\n)",
        err: <*fmt.wrapError | 0x220f7f3ff660>{
            msg: "SSH command on 172.20.20.226:22: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
occurred
```

##### Claude's conclusion

Exact match to the known recurring issue. No need to dig further into broker health since the root cause is already definitively confirmed live.

**Root cause:** `TestMgmtProxy` failed because its raw container pod's image `milan4zededa/evetest-ubuntu-ctr:1.2` cannot be pulled from Docker Hub — `kubectl describe pod mgmtproxy-test-container -n default` on `edge-dev1` shows it stuck in `ImagePullBackOff`/`ErrImagePull` with `pull access denied ... insufficient_scope: authorization failed`, confirmed live just now. This never lets the pod become Ready, driving the test's readiness-wait timeout, after which the SSH command polling for pod status itself hit its own context deadline — producing the outward "SSH ... context deadline exceeded" error, which is just a secondary symptom of the real (Docker Hub auth/registry) failure, not an EVE or SSH regression.

This is a known, recurring issue per `live-ledger.md`: the identical `TestMgmtProxy` failure with the same image, same `insufficient_scope: authorization failed` message, appeared on 2026-12-16 (run #150) and again on 2026-12-15 (run #145, where the root cause was additionally traced to a secondary routing/DNS blackhole issue on the device). This is at least the third consecutive night this exact test/image combination has failed this way, so it's an ongoing Docker Hub auth/registry problem with the `milan4zededa/evetest-ubuntu-ctr` image, not a new EVE regression. No other failure has been investigated yet in this run's artifacts, so there's no companion failure to compare against.

## [2026-12-16 -- 17.0.2-rc2 (run #150)](https://github.com/lf-edge/eve/actions/runs/49688659186)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/150/)

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

Host is healthy (28% CPU, no swap, 75% memory assigned — not overcommitted), so this is not an infra/resource-contention artifact. I have enough evidence.

**Root cause:** `edge-dev1` took a genuine kernel panic during cluster-ready wait (well before any deliberate power-cycle in the test), not a test-logic failure. The device's `/persist/kcrashes/dmesg-2026-12-16T01:29:25+00:00.log` shows a soft lockup on CPU#3 (kernel uptime ~476s) in a workqueue running `switchdev_deferred_process_work`, with the stuck stack `cache_tag_flush_range → intel_iommu_tlb_sync → __iommu_dma_unmap → ... → virtnet_poll → net_rx_action`, which escalated to `Kernel panic - not syncing: softlockup: hung tasks` and a hard reboot — confirmed by the harness log showing `edge-dev1` going `ONLINE -> BOOTING` at `01:32:59` with a fresh boot time of `01:32:00`, during the suite's "waiting for cluster nodes to become ready" loop. `evetest broker status` shows the host healthy (28% CPU, no swap, 75% VM-memory assigned), ruling out infra/resource contention.

This is a known, long-recurring issue: the identical IOMMU/virtio-net `cache_tag_flush_range`/`intel_iommu_tlb_sync`/`virtnet_poll` softlockup-panic signature is documented in `live-ledger.md` going back to 2026-12-03/2026-12-04, and has specifically hit `TestDNIDandBackupDNID`/`TestNodeClusterResilienceSuite` before with this exact panic stack (noted in the ledger as "the first observed instance of this panic signature causing `TestDNIDandBackupDNID`... but a continuation of a long-standing, unfixed kernel networking-driver reliability bug"). It is unrelated to the other `TestDNIDandBackupDNID` ledger entries from 2026-12-14 (silent freeze, no kcrash) and 2026-12-15 (zedkube/zedmanager deadlock) — those were different mechanisms. No PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host is healthy (9% CPU, no swap used, 69% memory assigned — not overcommitted), ruling out infra/resource contention.

**Root cause:** This is the same long-standing `zedkube`/`zedmanager` failover-designation deadlock already documented in `live-ledger.md` for `TestVMAppPurgeDuringFailover`, first identified 2026-11-15/2026-11-19 and recurring on nearly every nightly run since (including this run's own companion investigation in `live-investigation.md`, where the exact same test failed with the exact same mechanism). Live evidence on `edge-dev3` confirms it precisely: `edge-dev1` is `NotReady` (powered off to force failover) while `edge-dev2`/`edge-dev3` are `Ready`; `kubectl get vmirs,vmi,pods -n eve-kube-app` returns "No resources found", matching the test's "found []" assertion; and `edge-dev3`'s `zedbox` logs are still looping, well past the 900s timeout, with `zedkube.checkAppsStatus` permanently reporting app `b6a3f7fd-de7e-4344-84a5-e83653dda399` as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, and `zedmanager` permanently logging it as "not designated"/"suppressed" — so no domain config is ever handed to `domainmgr` and no VMIRS is ever created. The broker is healthy (9% CPU, no swap, 69% VM-memory assigned), ruling out infra/resource-contention.

This shares the same root cause as the earlier failure already investigated in this run (`live-investigation.md`), and is a known, unfixed, recurring bug — not a new regression.
#### TestClusterPVCRedownload

##### Failure

```
Device "edge-dev2": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

**Root cause:** `edge-dev2` suffered the same known chronic early-boot `mdev`/udev-coldplug OOM-killer storm already documented in `live-ledger.md`, and this time it proved fatal via a silent hard reset rather than self-resolving. Live console evidence (`evetest eve console-output -d edge-dev2`) shows its first boot (03:06:16Z) hit a dense, unbroken `mdev invoked oom-killer` / `Out of memory: Killed process ... (mdev)` storm during udev coldplug that escalated until `udevd` itself started killing its own workers ("`worker [308] terminated by signal 9 (Killed)`", "`failed while handling '/bus/machinecheck'`"/"`/bus/mei`"), immediately followed by a fresh GRUB/BdsDxe boot with no panic, oops, or sysrq text in between — an external/watchdog hard reset, not a captured kernel panic (confirmed by no `/persist/kcrashes` entries on the device). This lines up exactly with the harness's `edge-dev2` transition `ONLINE→SUSPECT` at 03:17:12 and recovery as a new boot (`restart counter 0→1`, boot time `2026-12-16T03:23:08Z`) — the unplanned reboot that, combined with the test's later deliberate power-cycle (`03:43:53`, bringing the total to 2), produced the "expected 1 reboot(s) but observed 2" mismatch. `evetest broker status` shows the host healthy (20% CPU, no swap, 69% VM memory assigned), ruling out current infra/resource contention as the cause.

This is a known, recurring issue per `live-ledger.md`: the identical mdev/udev-coldplug OOM-killer storm was first flagged 2026-12-03 as usually-benign background noise, and was already confirmed fatal with this exact mechanism against `TestClusterPVCRedownload` on 2026-12-05 (and against `TestKubeRegistrationClusterSetup` on 2026-12-04) — so this is a further recurrence of that long-standing, unfixed boot-time OOM issue, not a new regression. It does not share a root cause with this run's other already-investigated failures (`TestDNIDandBackupDNID`'s IOMMU/virtio-net softlockup panic, or `TestVMAppPurgeDuringFailover`'s zedkube/zedmanager deadlock) — different device, different mechanism (plain OOM exhaustion vs. kernel panic vs. application-level deadlock).

### TestNodeClusterSuite: failure analysis

#### TestMgmtProxy

##### Failure

```

wait for the raw container pod to become Ready
Unexpected error:
    <*fmt.wrapError | 0x4d04a185b40>: 
    failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time="2026-12-16T02:09:51Z" level=warning msg="DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2."
    )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time=\"2026-12-16T02:09:51Z\" level=warning msg=\"DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2.\"\n)",
        err: <*fmt.wrapError | 0x4d04a185b20>{
            msg: "SSH command on 172.20.20.226:22: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
occurred
```

##### Claude's conclusion

This matches exactly the first ledger occurrence for this same test. Confirmed: identical mechanism — same image, same `insufficient_scope: authorization failed` Docker Hub pull error.

Root cause: `TestMgmtProxy` is failing because its test pod image `milan4zededa/evetest-ubuntu-ctr:1.2` cannot be pulled from Docker Hub — kubelet's `kubectl describe pod` shows repeated `ImagePullBackOff`/`insufficient_scope: authorization failed` for that image, which is pulled directly by kubelet rather than via pillar's downloader. This drives the test's internal readiness-wait timeout, and the SSH command polling for pod readiness itself then hit its own context deadline, producing the outward "SSH ... context deadline exceeded" error reported by evetest — the SSH layer is just a secondary casualty of the primary pull failure, not an EVE/SSH regression. Live `kubectl describe pod` on edge-dev1 confirms the pod is still `0/1 ImagePullBackOff` with the identical `insufficient_scope` message. Per the ledger, this is the same root cause as the earlier `TestMgmtProxy` "first occurrence" entry in this same run's artifact set (line 53/80: Docker Hub auth/`ImagePullBackOff` for this exact image) — i.e. it's a recurrence within this very run, not a new issue, and points to an auth/registry-rate-limit problem with the `milan4zededa/evetest-ubuntu-ctr` Docker Hub image rather than an EVE device defect. No PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestClusterToSingleConversion

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
Device "edge-dev2": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

Host is healthy (20% CPU, no swap, 74% VM memory assigned) — infra contention isn't a contributing factor.

**Root cause:** Both `edge-dev1` and `edge-dev2` hit a genuine kernel panic, not a test-harness or pillar bug. Live evidence: `edge-dev1`'s console output shows, at kernel uptime 476s, CPU#3 soft-locked inside the `switchdev_deferred_process_work` workqueue (bridge switchdev deferred-processing under virtio-net RX), escalating to `Kernel panic - not syncing: softlockup: hung tasks`, followed by a kdump crash-kernel boot (the early OOM-killer storm right after is just that resource-starved crash kernel, not a separate bug) and a full reboot into the normal kernel. `edge-dev2`'s persisted `/persist/kcrashes/dmesg-2026-12-16T02:59:00+00:00.log` shows the identical call stack (`intel_iommu_tlb_sync` → `__iommu_dma_unmap` → `virtnet_poll` → `switchdev_deferred_process_work`), confirming both devices crashed from the same mechanism. `edge-dev1`'s device-info reboot reason came back as generic "Unknown reboot reason - power failure or crash" rather than citing a kcrash log path — its `/persist/kcrashes/` directory doesn't even exist — meaning the kdump capture didn't persist there this time, even though the crash kernel clearly ran (console shows the panic and the subsequent crash-kernel boot).

This is the exact same IOMMU/virtio-net/switchdev softlockup signature already investigated repeatedly in `live-ledger.md` — first recorded 2026-12-03 (run #93), and explicitly recurring against this same test, `TestClusterToSingleConversion`, on 2026-12-08 (run #118), plus multiple other nights/tests since. It's a known, long-standing, actively-recurring EVE kernel/IOMMU-virtio-net driver bug, not a new regression. This failure is unrelated to the earlier `TestMgmtProxy` failure recorded in this run's `live-investigation.md` (that one was a Docker Hub image-pull auth issue) — different subsystem, no shared root cause. No PR diff was supplied for this investigation, so no RELATED line is given.

## [2026-12-15 -- 17.0.2-rc2 (run #145)](https://github.com/lf-edge/eve/actions/runs/49434248675)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/145/)

### TestDeviceConnectivitySuite: failure analysis

#### TestActiveBackupBond

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-15 02:41:49.351904843 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The test timed out waiting for `DeviceMetric.LastProcessedConfig` (reported only via the device's periodic **metrics** POST), and live evidence shows exactly why that POST never landed in time. The active-backup bond (`bond1`) itself worked fine — DHCP completed at `02:41:57.745` (172.20.20.123) and `nim` logged "DPC verify: DPC passed network test" by `02:42:28.245`, and Adam's `adam-stdout` shows the device's `/config` GETs succeeding every few seconds throughout. The problem is isolated to zedagent's metrics-send path: at `02:41:51.46x` (just as `dhcpcd --release eth1` tore down `eth1`'s standalone lease of `172.20.20.42`), zedagent started a metrics POST attempt that picked `eth1` with that now-stale, released IP as its source address. That attempt didn't fail fast — it hung for the full configured 120s client timeout, only erroring at `02:43:51.465` ("`client.Do (timeout 120000000000) fail: ... context deadline exceeded`"), confirmed by zedagent's own self-reported watchdog warnings "`publishMetrics handler ... took a long time: 120`" / "`StillRunning(zedagentmetrics) took a long time: 138`". The test's wait window was exactly 120s (`02:41:50.442` → `02:43:50.443`), so this single stuck attempt on a dead interface consumed essentially the entire budget by itself, and `bond1` (which had a working IP/DNS by then) was never reached in that cycle.

This is the same general *failure class* already logged in the ledger for `TestLACPBond` (2026-12-14, further back pattern noted from 2026-11-20 onward): a stale/cached state left over from the pre-bond interface setup colliding with a fixed timer/timeout and landing right on top of a test's fixed wait window — there it was `DpcMinTimeSinceFailure`'s 5-minute retry gate, here it's a 120s HTTP client timeout wasted on a stale cached source IP for a just-released interface. However, I found no prior ledger entry for `TestActiveBackupBond` itself, so this specific test/mechanism pairing is new, not a repeat.

No PR diff was given, so no RELATED line.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Everything checks out. Here's the analysis.

**Root cause:** This is the same long-standing `zedkube`/`zedmanager` failover-detection deadlock documented extensively in `live-ledger.md` for `TestVMAppPurgeDuringFailover` — first identified 2026-11-15/2026-11-19, recurring on nearly every nightly run since (including both of the last two consecutive runs, 2026-12-13 and 2026-12-12). I confirmed it live: `edge-dev1` is `NotReady` in `kubectl get nodes` (powered off by the test to force failover) while `edge-dev2`/`edge-dev3` are `Ready`; `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` returns "No resources found" (zero VMIRS), exactly matching the assertion failure. `edge-dev3`'s `zedbox` logs are, right now, still looping the exact known signature well past the 900s timeout: `zedkube.checkAppsStatus` permanently reports app `bcd1ed66-efe4-4004-a458-03acf0d888fb` (`failover-purge-app`) as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, and `zedmanager.getKubeAppActivateStatus`/`publishAppInstanceStatus` log it as permanently "not designated"/"suppressed" — so no new-generation domain config is ever handed to `domainmgr` and no VMIRS of any generation gets created. `evetest broker status` shows the host healthy (15% CPU, no swap pressure), ruling out an infra/resource-driven flake. This is a known, unfixed, recurring bug, not a new regression, and shares no root cause with other suites currently in progress on this broker.

### TestNodeClusterSuite: failure analysis

#### TestMgmtProxy

##### Failure

```

wait for the raw container pod to become Ready
Unexpected error:
    <*fmt.wrapError | 0xfe5504f7a40>: 
    failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time="2026-12-15T02:17:00Z" level=warning msg="DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2."
    )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev1: SSH command on 172.20.20.226:22: context deadline exceeded (stderr: time=\"2026-12-15T02:17:00Z\" level=warning msg=\"DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2.\"\n)",
        err: <*fmt.wrapError | 0xfe5504f7a20>{
            msg: "SSH command on 172.20.20.226:22: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
occurred
```

##### Claude's conclusion

Not a meaningful match — nothing in the ledger describes this specific routing issue. I have enough evidence for a root-cause writeup.

###### Root cause

`TestMgmtProxy` was waiting for the raw k8s pod `default/mgmtproxy-test-container` to become `Ready`; it never did because its container image (`milan4zededa/evetest-ubuntu-ctr:1.2`, pulled directly from Docker Hub by kubelet, not via pillar's downloader) stayed in `ImagePullBackOff` (`kubectl describe pod` shows repeated `pull access denied ... insufficient_scope: authorization failed`), which drove the overall 3-minute test timeout and, incidentally, the SSH command that was polling it past its own context deadline.

Live investigation of `edge-dev1` found the actual cause: the device has **two default routes** — `via 10.244.245.1 dev eth1 metric 5000` (the cluster/pod overlay network) and `via 172.20.20.1 dev eth0 metric 5001` (the mgmt network where DNS/internet egress actually lives). Because the cluster-network route has the lower metric, it wins for any destination outside both local subnets — including the device's own DNS server, `10.16.16.25` (learned via DHCP on eth0, per `resolv.conf`'s "From eth0" comment). Pinging `10.16.16.25` with the default route gets 100% packet loss, but the identical ping forced out `eth0` succeeds instantly (0.7ms) — confirming traffic is being routed out the dead-end cluster interface instead of mgmt. This intermittently blackholes DNS lookups for external hosts like `registry-1.docker.io`, explaining the image-pull auth failure (an attempt that got through) and my own reproduction (a fresh curl to `registry-1.docker.io` from the device timed out on DNS resolution just now, while the SDN host itself reaches the same registry fine).

This does not match any prior `TestMgmtProxy` ledger entries — those were a volumemgr `CREATING_VOLUME`/CDI-uploadproxy-503 race and an apiserver REST-mapper cache bug, neither involving Docker Hub pulls or routing. Searching the ledger for this image, the `insufficient_scope` error, `ImagePullBackOff`, and route/metric signatures turned up nothing, so this is a new failure mode, not a known/recurring issue. It also doesn't share a root cause with any other failure collected in this run's artifact directories. No PR diff was supplied, so no relatedness verdict is given.
#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev3": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

This confirms the 2026-12-07 entry is the matching prior pattern (OOM-killer hard-reset, not the softlockup panic variant). I have enough evidence.

**Root cause:** `edge-dev3` suffered a silent hard reset, not a captured kernel panic. Its device info shows `restartCounter: 1` with `lastRebootReason: "Unknown reboot reason - power failure or crash" at 2026-12-15T02:51:30Z`, and the live console-output confirms the mechanism: starting at kernel uptime ~119s (right at udev/mdev coldplug), `mdev` repeatedly invokes the OOM-killer in an unbroken loop (hundreds of `Out of memory: Killed process ... (mdev)` entries) that never self-resolves, followed directly by a fresh GRUB/kernel boot at 02:51:12 UTC with no panic, oops, or sysrq text anywhere in between — i.e. the device was externally reset, not crash-dumped. Every tie-breaker-specific test checkpoint (workload exclusion, Longhorn, drain, app scheduling/placement) passed cleanly, so this is purely the harness's reboot-count check firing on an unrelated boot-time instability.

This is a known, recurring issue per `live-ledger.md`: the identical chronic mdev/udev-coldplug OOM-killer storm leading to an unexplained hard reset was first noted 2026-12-03 (run #93), and this exact test (`TestTieBreakerCluster`) hit the identical signature before on 2026-12-07 (run #113, then on `edge-dev1`). It does not share a root cause with this run's earlier `TestTieBreakerCluster`-adjacent investigation in this artifact set (`TestMgmtProxy`, a Docker Hub image-pull/routing issue) — those are unrelated. This is a distinct, separately-recurring failure mode from the 2026-12-08 softlockup-panic variant of the same test, but the same long-standing, unfixed early-boot OOM-killer bug as 2026-12-07, not a new regression.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for device "edge-dev1" to upgrade to 17.0.2-rc2-k-amd64
```

##### Claude's conclusion

###### Root cause

`edge-dev1`'s baseos upgrade to `17.0.2-rc2-k-amd64` is stuck: its `BaseOsStatus` has been parked in `LOADING` (state 107, fully-downloaded content tree already at state 108) since `02:35:59`, deferred by `baseosmgr`'s `shouldDeferForNodeDrain`. Live device logs show `zedkube` cordoned `edge-dev1` at `02:36:00` and has been retrying pod eviction every 5s ever since (still failing as of `02:56`, 20+ minutes) with the identical error: `evicting pod longhorn-system/instance-manager-1bd9b2528895d5758d8d542f68fae9c2 ... Cannot evict pod as it would violate the pod's disruption budget`. The broker shows the host at only 14% CPU with no swap, ruling out resource contention — this is a genuine wedge in the Longhorn instance-manager PDB blocking node drain, not an environment slowdown.

This is the identical mechanism, including the same pod name (`instance-manager-1bd9b2528895d5758d8d542f68fae9c2`), as the ledger's entry for `TestThreeNodesUpgrade` first recorded on 2026-12-04 (run #98, against `17.0.2-rc1`) — at that time flagged as a new, not-previously-tracked signature distinct from the test's other known failure modes (k3s single-node-bootstrap race, Proxmox `qmcreate` ZFS-lock timeout, two Longhorn-engine-stall variants). Tonight's run is a recurrence of that same unfixed Longhorn-instance-manager-PDB-vs-node-drain bug, first seen 2026-12-04 and now recurring again. I did not find evidence this shares a root cause with any other failure already logged earlier in tonight's run.

## [2026-12-14 -- 0.0.0-17.0-stable-f95931f6 (run #140)](https://github.com/lf-edge/eve/actions/runs/49188687594)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/140/)

### TestAppsSuite: failure analysis

#### TestWorkerPoolSaturation

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 53): timed out waiting for LastProcessedConfig >= 2026-12-14 01:44:02.296307575 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The suite's own device crashed, not just missed a timeout. At `2026-12-14 01:44:06.811` the device logs show `zedbox` (the monolithic pillar binary) panicking: `panic: send on closed channel` in `github.com/lf-edge/eve/pkg/pillar/cmd/downloader.objectMetadata.func1()` (`pillar/cmd/downloader/download.go:469`), a goroutine spawned from `objectMetadata` (`download.go:464`).

Tracing the code: `resolveHandler.delete()` (`pkg/pillar/cmd/downloader/resolvehandler.go:122-124`) closes a handler's `receiveChan`, while the long-lived goroutine spawned inside `objectMetadata`/`sendMetaDataRequest` (`download.go:459-482`) still holds and sends on that same channel (`receiveChan <- nil`) once its `doneChan` fires. There's no synchronization preventing `delete()` from closing the channel while that goroutine is mid-flight, so a send-after-close race panics the whole `zedbox` process whenever a resolve-handler teardown overlaps with an in-flight download's completion. The surrounding volumemgr/downloader logs right before the panic (rapid-fire `Resolve status create`/`deleteResolveConfig ... Done` across many content trees, six apps across two images) match exactly the burst of concurrent CAS-ingest/resolve activity that `TestWorkerPoolSaturation` deliberately creates by shrinking `volumemgr.worker.pool.size` to 1 — this stress is very good at hitting that timing window, even though the race itself isn't specific to the worker-pool code the test was written to exercise.

Once zedbox died, the watchdog detected `/run/zedbox.pid` gone (`01:44:07`), retried for 61s, its repair script (`watchdog-report.sh`) itself timed out, and it forced a device reboot (`01:46:10`) — well after the test's own 2‑minute `ApplyConfig` confirm-timeout had already fired at `01:46:04` (exactly 2 minutes after the config was fetched), so the reported "failed to confirm config version 53" is a direct symptom of this crash, not an unrelated slowness.

This is not in the nightly ledger — no prior entry for `TestWorkerPoolSaturation` exists — and `evetest/tests/apps/workerpool_saturation_test.go` itself was only introduced into `17.0-stable` by the "Copy evetest from master" commit, so this looks like the first run of this test on this branch, surfacing a pre-existing, previously-undetected `resolveHandler` channel-close race in the downloader rather than a known/recurring flake or a broker/host resource issue (the broker's host load/memory looked unremarkable).
#### TestVMAppPurgeReplacesVMIRS

##### Failure

```
Device "edge-dev": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

###### Root cause

This is not a new failure — it's the same crash as `TestWorkerPoolSaturation`, which ran immediately before it in this suite and panicked `zedbox` at 01:44:06 with `panic: send on closed channel` in `downloader.objectMetadata.func1()` (the resolveHandler/`receiveChan` close race documented in `live-investigation.md`), triggering a reboot at 01:45:08.

`TestVMAppPurgeReplacesVMIRS` runs on the KVM device (`HYPERVISOR=kvm`), so per its own code (`purge_replaces_vmirs_test.go:88`) it `Skipf`'s immediately — before ever calling `evetest.Setup()` to get its own device. Its deferred `evetest.Close()` then runs `checkRebootCounts` against the suite's still-shared `edge-dev` device, and since that device's `restartCounter` already incremented from the prior test's crash/reboot (`lastRebootReason`/`lastRebootStack` in the live `evetest eve info` output are byte-for-byte the same panic and stack as `TestWorkerPoolSaturation`'s), it reports "expected 0 reboot(s) but observed 1." No new bug was exercised here; this test effectively just inherited and surfaced the prior test's already-diagnosed crash because it skipped before isolating itself onto a fresh device.

This does not appear in `live-ledger.md` under either test name, consistent with the earlier finding that the underlying downloader race is a newly-surfaced, previously-unrecorded bug rather than a known recurring issue.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestApplicationNTPConfig

##### Failure

```
Device "edge-dev" failed to confirm the latest config (version 1): timed out waiting for LastProcessedConfig >= 2026-12-14 01:47:45.779700857 +0000 UTC
```

##### Claude's conclusion

###### Root cause

The device *did* fetch and fully process config version 1 within 2 seconds of submission (`zedagent` logs show `parseConfig`/`parseNetworkXObjectConfig`/`parseSystemAdapterConfig` completing at 01:47:47.666, right after the 01:47:45.779 submission), so `lastProcessedConfig` was correctly set locally. The test failure comes from the device then being unable to report that fact back to Adam in time: switching to the new network config (DHCP + explicit NTP override, which dropped the DHCP-provided DNS server/domain) triggered a ~114-second stall in zedagent's single-threaded deferred-send queue — the watchdog itself flagged this (`"DeferredEvent handler in zedagent took a long time... : 114"`, `"StillRunning(zedagentDeferredEvent) took a long time... : 114"`), and the underlying HTTP POST to `/info` ultimately failed with `read tcp 172.20.20.123:...->245.245.245.245:443: read: connection reset by peer` at 01:49:42 rather than failing fast. Adam's own access log confirms a complete ~114s blackout in contact from the device (last request at 01:47:48, next at 01:49:42), and a `/metrics` POST shortly after that also needed the full 120s `timer.send.timeout` before failing with `context deadline exceeded`. All of this happened just past the test's own ~122s wait window (submitted 01:47:45.78, timed out 01:49:47), i.e. the device was only seconds away from successfully reporting the already-processed config. The broker host is healthy (96 CPUs at 26% use, no swap, 81% of memory assigned but not overcommitted), so this isn't host contention — it looks like a transient SDN/connection-tracking hang tied to the mid-test DPC/DNS switchover rather than a pillar config-processing bug. I found no mention of this signature (`TestApplicationNTPConfig`, this "connection reset by peer"/114s-stall pattern) anywhere in `live-ledger.md`, so this is a new, not-previously-recorded failure mode, and it doesn't share a root cause with any other failure noted for tonight's run (none have been logged yet in this session). No PR diff was supplied for this investigation, so I can't assess relatedness to a specific change.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```
Device "edge-dev3": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

###### Root cause

`edge-dev3` took one extra, unplanned reboot in the middle of the test (well before any deliberate power-cycle), which is what the harness's final check flagged as "expected 1 reboot(s) but observed 2." Live/archived newlog evidence shows the device's pillar logs run completely normally up to `01:28:46.858Z` (a routine `domainmgr`/`watcher` memory-diff log line), then go **totally silent** — zero log output of any kind, not even watchdog heartbeat/`watcher` heap samples that normally fire every few seconds — until `01:40:04.05Z`, when a brand-new `Linux version 6.12.96-linuxkit...` boot message appears (confirmed via `evetest eve info`'s `lastRebootReason: "Unknown reboot reason - power failure or crash" at 2026-12-14T01:40:49Z`). Just before the gap, the on-device `watchdog` daemon had printed a full restart banner (`watchdog now set to 60 seconds`, `hardware watchdog identity: iTCO_wdt`) at `01:28:29`, consistent with the daemon having been killed/restarted shortly before the whole VM froze and the hardware watchdog eventually force-reset it — there's no `/persist/kcrashes` dmesg on the device and no panic/oops/softlockup text anywhere in the salvaged logs, so this was a silent freeze-then-hard-reset, not a kernel panic. `evetest broker status` currently shows the host moderately loaded (18% CPU but load average 19–27 on 96 CPUs, 79% of host memory committed to VMs) — not conclusive for the time of the incident, but consistent with possible host-side contention.

This is a known, recurring class of flakiness in the `live-ledger.md`: "expected N reboot(s) but observed N+1" caused by an unexplained hard reset has hit multiple different cluster tests on 2026-12-03, 2026-12-04 (×2, run #98 — including an edge-dev1 case with the *exact* same signature: clean logs up to a point, then silence, then a fresh boot with `Unknown reboot reason - power failure or crash` and no panic trace), 2026-12-05 (run #103, an OOM-storm variant), 2026-12-07, and 2026-12-08. Tonight's occurrence hits `TestDNIDandBackupDNID` specifically for the first time with this exact "silent freeze, no kcrash" sub-signature, but it is clearly the same long-standing, unresolved environment/infrastructure issue, not a new regression — every subsequent test checkpoint (`vm2-failed-back`, `vm2-failback-placement-verified`, etc.) completed successfully, and the suite only failed on the trailing reboot-count assertion.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker host is loaded (80% VM memory, load ~21 on 96 CPUs) but not swapping — not an obvious infra cause, consistent with prior nights' investigations where this same deadlock occurred under healthy and loaded hosts alike.

###### Root cause

This is the well-known, long-standing `zedkube`/`zedmanager` failover-designation deadlock documented extensively in the ledger (first seen 2026-11-15/19, recurring on nearly every nightly run since, most recently 2026-12-12 run #129 and 2026-12-08). Live evidence on `edge-dev3` confirms the exact signature: `edge-dev1` (DNID node) is `EVE_DEVICE_STATE_SUSPECT`/deliberately powered off, while `edge-dev2`/`edge-dev3` are `ONLINE`; the app `failover-purge-app` (UUID `f6b1955c-5eff-4199-9294-4cf4b72053c9`) permanently reports `IsDNidNode:false ScheduledOnThisNode:false` from `zedkube.checkAppsStatus`, `zedmanager.getKubeAppActivateStatus` logs "not designated... onTheDevice false" continuously, and `publishAppInstanceStatus` stays permanently "suppressed" — so no new-generation domain config is ever handed to `domainmgr` and no VMIRS is ever created. `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` confirms "No resources found," exactly matching the test's "found []" assertion.

This is a distinct failure from the `TestDNIDandBackupDNID` issue already recorded tonight in `live-investigation.md` (that was a silent host freeze/hard-reboot, unrelated subsystem) — this one is purely the recurring `zedkube`/`zedmanager` deadlock. Per the ledger this has now recurred on nearly every nightly run for almost a month; it is a known, unfixed bug, not a new regression. The broker host is under moderate load (80% VM memory assigned, load ~21/96 CPUs, no swap) but this signature has appeared under both loaded and idle hosts previously, so infra contention is not implicated.
#### TestClusterPVCRedownload

##### Failure

```
Device "edge-dev1": expected 1 reboot(s) but observed 2
Device "edge-dev2": expected 1 reboot(s) but observed 2
Device "edge-dev3": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

**Root cause:** All three devices (`edge-dev1`, `edge-dev2`, `edge-dev3`) took an unplanned extra reboot during initial cluster bootstrap, well before the test's own deliberate `PowerOff`/`PowerOn` cycle (checkpoints `nodes-powered-off`→`nodes-powered-on` at 04:04:17–19, which produced the expected single restart). Live console evidence shows two distinct, already-known failure modes landed simultaneously on different nodes: `edge-dev1` and `edge-dev3` each hit a genuine `Kernel panic - not syncing: softlockup: hung tasks` on CPU#3 around uptime ~340–472s (the same IOMMU/virtio-net `switchdev_deferred_process_work` softlockup panic documented in the ledger since 2026-12-03/2026-12-04, including a prior hit on this very test on 2026-12-04), while `edge-dev2` instead ran into the chronic early-boot `mdev`/udev-coldplug OOM-killer storm (123 consecutive `mdev invoked oom-killer` cycles from uptime 11s–113s) that never self-resolved and forced a hard reset with no panic trace — exactly the mechanism the ledger already recorded as fatal against this same test on 2026-12-05. Both are known, recurring, unfixed infrastructure/kernel reliability issues, not a new regression and not specific to this test's logic — every one of the test's own assertions (vm1 reactivation, no-redownload verification) completed and passed cleanly afterward (`no-redownload-verified` at 04:17:57); only the harness's trailing reboot-count check at `Close()` failed. This is a different manifestation from this run's earlier `TestDNIDandBackupDNID` failure (which showed a silent freeze with no OOM/panic evidence at all), so it does not share that specific root cause, though it belongs to the same broad, long-standing "extra reboot during early boot" flakiness family extensively logged in `live-ledger.md`. `evetest broker status` currently shows the host moderately loaded (14% CPU, load 11–13/96 CPUs, 78% memory committed to 68 running VMs, no swap) — not conclusive for the time of the incident but consistent with the background OOM-storm pattern that has recurred under both loaded and idle hosts previously.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000985874s (excluding download) waiting for app "c0047936-9755-48a8-a7fe-4b7ab88247f4" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Device time is 01:16:14 — resolve calls fired at 01:10:43/44 and `/run/downloader/ResolveStatus/` is empty aside from a stale `restarted` marker file, confirming the resolve for both content trees never completed (~5.5 minutes stuck), while `zedbox` (pid 2888) is still alive and not watchdog-tripped, i.e. wedged rather than crashed.

This is the same known, long-recurring `downloader`/`ociutil.manifestsDescImg` tag-resolve hang documented repeatedly in `live-ledger.md` for this exact test (`TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog`), first seen 2026-11-15 and recurring on 2026-12-01 and again 2026-12-11 — the resolve HTTP call to the registry has no context/timeout, so when it stalls the content tree sits forever in `RESOLVING_TAG`, which is exactly the "last state: RESOLVING_TAG" seen in this run's timeout. This is a continuation of that unfixed bug, not a new regression, and the broker host looked healthy (no indication of resource contention), further supporting the same root cause rather than an infra issue.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/upgrade/cluster_upgrade_test.go:191 with:
Unexpected error:
    <*fmt.wrapError | 0x339308b4b7a0>: 
    unable to reach app "71edd736-e3c5-49c1-886e-8e1333f2184e" SSH on device "edge-dev1": no reachable endpoint among [172.20.20.226:2222]
    {
        msg: "unable to reach app \"71edd736-e3c5-49c1-886e-8e1333f2184e\" SSH on device \"edge-dev1\": no reachable endpoint among [172.20.20.226:2222]",
        err: <*errors.errorString | 0x339306e10130>{
            s: "no reachable endpoint among [172.20.20.226:2222]",
        },
    }
occurred
```

##### Claude's conclusion

Host is healthy (19% CPU, no swap pressure, 76% memory assigned but not overcommitted). This rules out environment/resource causes.

**Root cause:** The app `upgrade-app` (`71edd736…`) migrated off `edge-dev1` during the rolling cluster upgrade — live inspection confirms it's now `Running` on `edge-dev2` (`kubectl get vmi` shows `upgrade-app-71edd-0chhhh` on node `edge-dev2`, and its `virt-launcher` pod there is `3/3 Running`), while `edge-dev1`'s own `app-info` history ends in `state:INITIAL` with no further boot events. The test (`cluster_upgrade_test.go:191`) kept polling the fixed SSH endpoint `edge-dev1:172.20.20.226:2222`, which genuinely has nothing to serve the app anymore, hence the 900s timeout. The 3-node k3s cluster itself formed correctly (`kubectl get nodes` on edge-dev1 shows all three nodes `Ready control-plane,etcd`), ruling out the test's other known k3s-bootstrap-race and Proxmox ZFS-lock failure modes, and the broker host is not under resource pressure (19% CPU, no swap, memory not overcommitted).

This is the same mechanism already documented twice before in the ledger for `TestThreeNodesUpgrade` (lines ~2008 and ~1364-ish entries show identical "SSH-reach timeout against edge-dev1:172.20.20.226:2222" with the app relocated to a different node — edge-dev2 in one case, edge-dev3 in another), attributed to a harness gap: the test polls a fixed device instead of resolving which node currently hosts a migrated/rescheduled app (a `FindDeviceHostingApp`-style bug). This is a well-established, recurring known issue for this test, not a new regression.

## [2026-12-13 -- 0.0.0-17.0-stable-f95931f6 (run #135)](https://github.com/lf-edge/eve/actions/runs/49048668313)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/135/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7796  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"DQPGCJC6"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd11"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd7"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{device:"nbd0"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd15"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd14"}  storageList:{device:"nbd6"}  storageList:{device:"nbd8"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/hostfs"  total:282}  bootTime:{seconds:1797128932}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr49048668313-17.0.2-rc1-16-gf95931f6-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"05f52071-1f47-437f-872c-41fb73fbbe00"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-13T02:29:38.780414703Z"  lastRebootTime:{seconds:1797128978  nanos:780414703}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797129053  nanos:495183884}  lastSucceeded:{seconds:1797129483  nanos:324717138}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1797129423  nanos:56910032}}  usage:PhyIoUsageMgmtOnly  networkUUID:"9c8a8f86-5552-4abb-af99-8215a723db19"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797129053  nanos:495183884}}  pnac_status:{}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{timestamp:{seconds:1797129483  nanos:324419563}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"948cca60-148a-4053-958e-4e9c5a6cfd4c"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797129053  nanos:495183884}}  pnac_status:{}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797129483  nanos:293735824}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"b39bb893-8034-4ad1-8fd6-8a8b9bb06d17"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797129053  nanos:495183884}}  pnac_status:{}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  location:{UnderlayIP:"80.81.249.9"  City:"Berlin"  Country:"DE"  Loc:"52.5244,13.4105"  Org:"AS15657 Speedbone Internet & Connectivity GmbH"  Postal:"10119"}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving"  timestamp:{seconds:1797129483  nanos:292232731}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"4bff8bfd-bf99-4ac7-bdaf-5abd220046ba"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1797129053  nanos:495183884}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797129039  nanos:84894024}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xad\xff/d$'\xf9\x97\xf9L \xa7\xca\x00\x14\xaf\xbc\xe7i\xbf@m3\x9a\xe0Bz!J\xb6\x96\xe4"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

I have enough live evidence already confirming the exact known signature. No need for more digging.

**Root cause:** This is a confirmed recurrence of a known, recurring `TestDNSFunctionality` bug. Live `DeviceNetworkStatus` on the paused device shows `eth2` has `DNSServers:["10.35.7.25"]` configured and `Up:true`, yet `LastSucceeded` is stuck at `0001-01-01T00:00:00Z` the entire time (`LastFailed` at 02:38:03), with `LastError: "...interface eth2: no DNS server available"` — despite a DNS server clearly being present in status, the controller-connectivity test on `eth2` never succeeds, so it never satisfies the "DPC is healthy" condition the test's `Eventually` requires. `eth3`'s concurrent failure ("server misbehaving" from `10.35.4.25`) is the DNS-resolution error the test actually expects on that port, so `eth2` is the blocker, not `eth3`. `evetest broker status` shows the host healthy (10% CPU, no swap, ample memory), ruling out infra contention. Per `live-ledger.md`, this is the identical signature first seen 2026-11-29 (run #73) and recorded again 2026-11-30 (run #78) — tonight's occurrence confirms it as an ongoing, unresolved, recurring issue (`eth2` falsely reporting "no DNS server available" despite a configured DNS server), not a new regression. This does not share a root cause with any other failure in tonight's run (the suite's own `TestDHCPIPv4Only`/`TestStaticIPv4Only`/`TestPNACWithProxy`/`TestPNACWithoutProxy` entries are separate tests).

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This is exactly the same deadlock signature as the already-root-caused failure in last night's run (2026-12-12, run #129), still looping live right now, well past the 900s timeout.

**Root cause:** Live inspection of `edge-dev3` confirms the same `zedkube`/`zedmanager` failover-designation deadlock reported last night: `edge-dev1` is `EVE_DEVICE_STATE_SUSPECT`/`NotReady` (deliberately powered off by the test), while `edge-dev2`/`edge-dev3` are `Ready`/`ONLINE`. On `edge-dev3`, `zedkube.checkAppsStatus` and `zedmanager.getKubeAppActivateStatus` are still looping right now, permanently reporting app `07165df3-d8f3-4320-ada8-043e5aa79ea1` as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` / "not designated," so `publishAppInstanceStatus` stays permanently suppressed, no domain config is ever handed to `domainmgr`, and `kubectl get vmirs,vmi,pods -n eve-kube-app` returns "No resources found" — exactly matching the test's "found []" assertion. The broker host is healthy (3% CPU, 0.6GiB/8GiB swap, 40% memory committed), ruling out infra contention.

Per `live-ledger.md`, this is a known, long-standing, recurring issue — first identified 2026-11-15/2026-11-19 and recurring on nearly every nightly run since, including the identical failure in `TestVMAppPurgeDuringFailover` just last night (2026-12-12, run #129) and also on 2026-12-08. This is not a new regression; it's a continuation of the same unfixed `zedkube`/`zedmanager` failover-detection deadlock.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
Timed out waiting for device "edge-dev" to upgrade to 0.0.0-pr49048668313-17.0.2-rc1-16-gf95931f6-kvm-amd64
```

##### Claude's conclusion

###### Root cause

The device never actually failed to download — it's wedged mid-install. `BaseOsStatus` for the new image sits in `LOADING` with `PartitionDevice` unset, and the matching `ContentTreeStatus` reached `LOADED` at 100% (all blobs, including the manifest `sha256:69d8fb73...`, are present and verified in the containerd-user content store). `baseosmgr`'s log shows it handed the install off to its worker at `01:54:04.616` (`installWorker to install ... to IMGB`, `WriteToPartition IMGB, /dev/vda3`), then nothing — no `installWorker DONE`, no error, ever again, right through the ~25-minute uptime I observed live. Live inspection confirms the stall: `zedbox` is idle (97.9% CPU idle, load ~0.2), no process/thread is in uninterruptible (D) state, but the write goroutine's open fd to `/dev/vda3` has `pos: 0` — meaning `zboot.WriteToPartition`'s `registry.Puller.Pull()` call (reading the already-local CAS content and streaming it onto the raw partition) never got past its first write, i.e. it's deadlocked rather than slow. The `baseosmgr.touch` watchdog file is still being refreshed, so the agent's main loop is alive; only this specific worker job is stuck. This isn't host contention — the broker shows the Proxmox host at only ~11% CPU and plenty of free storage/memory, and the sibling `TestEVEUpgradeKVMtoKVM` test (same run, plain HTTP-datastore baseos upgrade) passed cleanly in 746s, so the hang is specific to this OCI-datastore install path, not a run-wide issue.

This exact symptom (baseosmgr's `WriteToPartition`/`installWorker` stuck indefinitely with the partition fd never advancing) does **not** appear anywhere in the ledger — it's a new failure signature, not a previously known/recurring issue for this or any other test. No PR diff was supplied for this investigation, so I can't judge relatedness to a specific change; the most recent commit on the branch (`f95931f66`, kube-init servicelb/Traefik cleanup) is unrelated to baseosmgr/zboot/CAS code.

## [2026-12-12 -- 0.0.0-17.0-stable-f95931f6 (run #129)](https://github.com/lf-edge/eve/actions/runs/48909784586)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/129/)

### TestKubeRegistrationSuite: failure analysis

#### TestKubeRegistrationClusterSetup

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "native-k8s-cluster" (device "edge-dev3")
```

##### Claude's conclusion

###### Root cause

The cluster never came up because `edge-dev1` (the chosen k3s bootstrap/server node) got permanently wedged during its first-boot component deployment: the `cdi-deployment` pod in namespace `cdi` has been in `CrashLoopBackOff` since ~02:40 with every container start producing the identical fatal error `exec /usr/bin/cdi-controller: exec format error` (confirmed live, current restart count 9 and climbing, crash recurring every retry). `kube-init`'s own log on `edge-dev1` shows it's been stuck at `deploy: cdi: ready starting` / `waiting for CDI /cdi {.status.phase}=Deployed` continuously since 02:40:21 (still stuck as of now, 25+ minutes later), which blocks it from ever reaching `RUNNING`/`CLUSTER_TRANSITION` and becoming a joinable bootstrap server. Consistent with that, `edge-dev2` and `edge-dev3`'s own `k3s-install.log`s show them waiting in a loop since 02:43:39 on `"server not yet in cluster mode"` for the bootstrap server at `10.244.244.2` (edge-dev1) — 121 failed attempts by the time the test gave up at 03:02:39 — which is exactly the suite's "Timed out waiting for cluster nodes to become ready" failure.

`exec format error` indicates the `quay.io/kubevirt/cdi-controller:v1.66.1` image pulled onto this amd64 device contains a binary that the kernel can't execute (wrong architecture or a corrupted/truncated layer) — other CDI pods using different images (`cdi-apiserver`, `cdi-operator`, `cdi-uploadproxy`) are all healthy, isolating the problem to that one image/binary rather than general host or storage contention. The broker host (`pve-kratos`) is only moderately loaded right now (31% CPU, 0 swap, 78% memory assigned to 65/72 VMs), so this doesn't look like the resource-starvation pattern behind most prior CDI-crash-looping entries in the ledger. I searched `live-ledger.md` for `exec format error`, `cdi-controller`, and `cdi-deployment` and found no prior occurrence of this exact signature — CDI crash-looping has happened before (e.g. 2026-11-22, 2026-11-23, 2026-11-24 runs), but always as a symptom of host I/O/CPU contention (`ContainerCreating`/`CreateContainerError`, kine/sqlite stalls), never this specific binary-exec failure — so this is a new, not-previously-tracked failure mode, not a recurrence of the known single-node-bootstrap-race or resource-starvation issues. `edge-dev1` also suffered one unexplained reboot at 02:38:34 just before this boot sequence began, but that happened before the cluster-config wait started and doesn't appear to be the proximate cause of the timeout.
#### TestKubeRegistrationAddNode

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationAddNode builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This confirms it directly: `addnode_test.go:80` calls `requireKubeRegCluster`, which checks for a cluster set up by `TestKubeRegistrationClusterSetup` and fails immediately (`helpers_test.go:151`) with "No cluster was set up" when that prior subtest didn't succeed — this is a hard dependency check in the test harness, not a new independent failure.

No new live diagnosis is needed beyond confirming the dependency: this failure is the direct, mechanical downstream consequence of `TestKubeRegistrationClusterSetup` failing earlier in this same suite run (already root-caused in `live-investigation.md`), where `edge-dev1`'s `cdi-controller` pod was stuck in `CrashLoopBackOff` with `exec format error`, preventing the k3s cluster from ever forming. Since `TestKubeRegistrationAddNode` is gated by `requireKubeRegCluster`/`helpers_test.go:151`, it was always going to fail as soon as cluster setup failed — there's no independent evidence to gather here (the device list currently shows fresh `BOOTING` devices from a later, unrelated test attempt starting at 03:09–03:11, not the original failed cluster). This is a cascading failure, not a separate root cause, and the ledger's prior CDI-crash-loop entries (2026-11-22 through 2026-11-24) were all resource-contention-driven `ContainerCreating`/storage-stall symptoms, so today's `exec format error` is still a new, not-previously-tracked variant per the earlier analysis.
#### TestKubeRegistrationLonghornDisks

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationLonghornDisks builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This failure is directly explained: `TestKubeRegistrationLonghornDisks` requires the cluster formed by `TestKubeRegistrationClusterSetup`, and fails identically to `TestKubeRegistrationAddNode` before it — both are mechanical downstream consequences of the same earlier failure, not independent bugs.

**Root cause:** `TestKubeRegistrationLonghornDisks` is gated the same way `TestKubeRegistrationAddNode` was (a `requireKubeRegCluster`-style check in `helpers_test.go`), and since `TestKubeRegistrationClusterSetup` already failed earlier in this run, every subsequent subtest in the suite that depends on a live cluster is guaranteed to fail with "No cluster was set up." This is a cascading failure sharing the exact same root cause already documented in `live-investigation.md`: `edge-dev1`'s `cdi-controller` pod got stuck in `CrashLoopBackOff` with `exec format error` (binary/image arch mismatch or corrupted layer for `quay.io/kubevirt/cdi-controller:v1.66.1`), which prevented `kube-init` from ever completing CDI deployment and left the k3s bootstrap server unable to come up, so `edge-dev2`/`edge-dev3` timed out waiting to join. Per the earlier analysis, this exact `exec format error` signature is new and not previously recorded in `live-ledger.md` (prior CDI crash-loop entries, e.g. 2026-11-22 through 2026-11-24, were all resource-contention/storage-stall symptoms, not this binary-exec failure), so there's no further evidence to gather for this particular subtest beyond confirming the dependency chain.
#### TestKubeRegistrationManifestUpdate

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationManifestUpdate builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This confirms it live: devices are mid-boot from a later, independent retry attempt (not the original failed cluster), consistent with the earlier analysis.

**Root cause:** `TestKubeRegistrationManifestUpdate` fails for the same mechanical reason as the other downstream subtests in this suite run — `requireKubeRegCluster` (`evetest/tests/kuberegistration/helpers_test.go:149-154`) hard-fails any subtest that doesn't find a cluster already built by `TestKubeRegistrationClusterSetup`, and `manifestupdate_test.go:69` calls it directly. This is a cascading failure, not an independent bug: it shares the exact same root cause already recorded in `live-investigation.md` and `TestKubeRegistrationAddNode`/`TestKubeRegistrationLonghornDisks`'s entries — `edge-dev1`'s `cdi-controller` pod stuck in `CrashLoopBackOff` with `exec format error` on `quay.io/kubevirt/cdi-controller:v1.66.1`, which prevented `kube-init` from ever completing CDI deployment and left the k3s bootstrap server unable to come up. Per the earlier analysis, this specific `exec format error` signature is new and not previously recorded in `live-ledger.md` (prior CDI crash-loop entries there, e.g. 2026-11-22 through 2026-11-24, were all resource-contention/storage-stall symptoms, not a binary-exec-format failure), so there is no new evidence to gather for this subtest beyond confirming the dependency chain, which live `evetest status` does.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```
timed out after 6m0.001218184s (excluding download) waiting for app "96d07cb2-a32a-4128-a30f-1b7996eba400" () on device "edge-dev1" to reach RUNNING state (last state: INVALID)
```

##### Claude's conclusion

###### Root cause

Live inspection of edge-dev1 (the node vm2 was supposed to fail over to, since designated node edge-dev3 was deliberately powered off at 02:28:15) shows the app `96d07cb2-a32a-4128-a30f-1b7996eba400` (vm2) stuck in `INVALID` state for the full 6-minute wait. Pillar logs confirm why: `zedkube.checkAppsStatus` permanently reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` for this app on edge-dev1 (unchanged from 02:27:27 through 02:34:16, well past the test timeout), and `zedmanager.getKubeAppActivateStatus`/`publishAppInstanceStatus` logs show the exact same loop: `not designated, ..., onTheDevice false` → `publishAppInstanceStatus(...) suppressed: IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`. Since the status is permanently suppressed, zedmanager never hands a domain config to domainmgr, so the app never even starts booting on the backup node. `evetest broker status` shows the host only moderately loaded (21% CPU, 79% VM memory assigned, no swap), ruling out infra contention.

This is exactly the long-standing `zedkube`/`zedmanager` failover-detection deadlock extensively documented in `live-ledger.md`, first identified 2026-11-15/2026-11-19 and recurring on nearly every nightly run since, almost always surfacing via `TestVMAppPurgeDuringFailover`. Tonight's run is notable in that this same underlying deadlock mechanism manifested in `TestDNIDandBackupDNID`'s "wait for vm2 to activate on a backup node" step instead — this test has failed twice before in the ledger, but with different root causes each time (an IOMMU/virtio-net kernel panic once, a test-harness stale-cache bug another time), so this is the first confirmed instance of the known zedkube/zedmanager deadlock itself causing `TestDNIDandBackupDNID` to fail, though it's the same long-standing, unfixed bug as the many `TestVMAppPurgeDuringFailover` occurrences.

No PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host is healthy (18% CPU, no swap used, ample memory/storage), ruling out infra contention. I have enough to write the conclusion.

**Root cause:** This is the same long-standing, known `zedkube`/`zedmanager` failover-designation deadlock documented extensively in `live-ledger.md` (first identified 2026-11-15/2026-11-19, recurring on nearly every nightly run since — most recently 2026-12-08 for this exact test). Live inspection confirms it exactly: `edge-dev1` (the DNID node) is `NotReady`/`EVE_DEVICE_STATE_SUSPECT` after being deliberately powered off, while `edge-dev2`/`edge-dev3` are `Ready`/`ONLINE`; on `edge-dev3`, `zedkube.checkAppsStatus` and `zedmanager.getKubeAppActivateStatus` are still looping live (right now, past the 900s timeout) permanently reporting app `0ea20f08-02c9-4db4-ad95-2de21f98c5f7` as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` / "not designated", so `publishAppInstanceStatus` stays permanently suppressed, no domain config is ever handed to `domainmgr`, and `kubectl get vmirs,vmi,pods -n eve-kube-app` returns "No resources found" — exactly matching the test's "found []" assertion. The broker host is healthy (18% CPU, no swap, ample memory/storage), ruling out infra contention. This also shares the same root cause as the `TestDNIDandBackupDNID` failure investigated earlier in this run (recorded in `live-investigation.md`), and per `live-ledger.md` this is a known, unfixed, recurring issue dating back to 2026-11-15/2026-11-19, not a new regression.

### TestNodeClusterSuite: failure analysis

#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev2": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

The host is moderately loaded (19% CPU, 79% of memory assigned to running VMs) but not obviously overloaded — nothing there points to broker contention as the cause.

**Root cause:** `edge-dev2` suffered a genuine kernel panic during the cluster-bootstrap window: at kernel uptime 452s (boot that started ~03:55:45 UTC), CPU#3 soft-locked for 22s inside the `switchdev_deferred_process_work` workqueue (bridge switchdev deferred processing), with the call trace running through `virtnet_poll → receive_buf → virtqueue_get_buf_ctx → vring_unmap_one_split → __iommu_dma_unmap → intel_iommu_tlb_sync`, ending in `Kernel panic - not syncing: softlockup: hung tasks` (tainted `SOFTLOCKUP`), followed by an automatic reboot — which is exactly the unexpected reboot the harness flagged on `Close()` even though every test checkpoint (app scheduling, placement, running) had already passed cleanly before it. This is the identical bridging/virtio-net/IOMMU softlockup signature already logged twice before for `TestTieBreakerCluster` in `live-ledger.md`: first seen 2026-12-03 (run #93) as a general pattern, and this exact test/signature combination recorded again on 2026-12-08 (run #118, on `edge-dev3` then). It's a known, actively-recurring EVE kernel networking (bridge + virtio-net + IOMMU) bug, not a new regression, and it does not overlap with the other `TestTieBreakerCluster` ledger entry (2026-12-07, run #113, a separate early-boot OOM-killer/hard-reset issue on `edge-dev1`) — those are two distinct recurring failure modes that happen to hit the same test.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00199621s (excluding download) waiting for app "f7438db4-a053-4601-adbf-d3b0ca748966" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (28% CPU, no swap, moderate memory commitment), ruling out infra contention as the cause.

###### Root cause

Both app content trees in this test (`f70e9a2e…` / acl-app-1-image and `2f1781bc…` / acl-app-2-image, both `lfedge/evetest-ubuntu-ctr:1.0`) are stuck in `State:101` (RESOLVING_TAG) with empty `ContentSha256`, confirmed live on `edge-dev`. Logs show `downloader`'s `resolveHandler` fired `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` for both datastores at 01:15:56, but neither ever logged a completion/error, and `/run/downloader/ResolveStatus/` has zero entries for either — the goroutines are wedged, not crashed (`zedbox` pid 2903 is still alive and not watchdog-tripped). `volumemgr` retried `MaybeAddResolveConfig` for both at 01:20:41 with no new resolve activity following. `pkg/pillar/cmd/downloader/resolveconfig.go`, `resolveimg.go`, and `syncop.go` still have no `"context"` import on this branch, so the OCI tag-resolve HTTP call has no deadline. The broker host is healthy (28% CPU, no swap), ruling out infra contention.

This is the same known, long-recurring bug extensively documented in `live-ledger.md` for this exact test (`TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog`), first seen 2026-11-15 and recurring repeatedly since (most recently 2026-12-01 against `acl-app-1`, and again just last night, 2026-12-11, against `acl-app-2`). Tonight's run is notable in that *both* sibling content trees wedged simultaneously rather than just one, but the mechanism (missing HTTP context/timeout on the tag-resolve call) is identical — this is a continuation of the same unfixed `downloader` bug, not a new regression.

## [2026-12-11 -- 0.0.0-17.0-stable-f95931f6 (run #123)](https://github.com/lf-edge/eve/actions/runs/48686438038)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/123/)

### TestAppRoutingSuite: failure analysis

#### TestAppRoutingSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

The broker at 10.208.13.88:50221 is still unreachable right now (same TCP i/o timeout), confirming this is an ongoing outage, not a transient blip.

**Root cause:** This is a pure test-infrastructure outage, not an EVE/pillar bug. The harness never got past bringing up its local Adam controller (`adam-stdout` shows Adam started cleanly at 01:11:04) before `Init()` tried to reach the evetest-broker (the component that provisions the EVE device VM/SDN on the hypervisor host) at `10.208.13.88:50221` and hit a TCP-level `i/o timeout` ~20s later — the connection never even established, let alone RPC'd. `evetest status` confirms "No EVE devices found," so no device or SDN was ever provisioned, and re-running `evetest broker status` live right now reproduces the identical `dial tcp 10.208.13.88:50221: i/o timeout`, showing the broker is still unreachable (ongoing outage, not a one-off blip) — so `evetest broker status`'s own environment/VM-load diagnostics can't be gathered either, since that RPC itself is what's failing. I searched all 22 nightly runs in `live-ledger.md` for this broker address, this port, or any "failed to connect to the broker" signature and found no match — unlike the Proxmox-side `qmcreate`/storage-lock timeouts logged before, this is a new/first-seen failure mode: the broker host itself (not a specific VM provisioning step) appears unreachable. Since this failure occurred before any device-level code ran, it cannot share a root cause with any prior EVE-code-level failure in the ledger.

### TestAppsSuite: failure analysis

#### TestAppsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No prior occurrence of this exact broker-connectivity failure in the ledger — this is new, not a recurring known issue.

###### Root cause

This failure occurred inside `evetest.Init()` (`harness.go:936`) before any EVE device or SDN was ever created — the harness got as far as starting its own local gRPC/Adam/image servers (01:11:04) but then failed trying to dial out to the evetest-broker at `10.208.13.88:50221`, timing out 20s later with `rpc error: code = Unavailable ... dial tcp 10.208.13.88:50221: i/o timeout`. This is a pure infrastructure/network connectivity problem between this runner and the remote broker host, not an EVE or test-code bug — no app, zedbox, or SDN state was ever touched. I confirmed this live: running `evetest broker status` and `evetest status` myself, minutes after the original failure, reproduced the exact same `dial tcp 10.208.13.88:50221: i/o timeout` error, and `evetest status` reports "No EVE devices found," meaning the broker is still unreachable from this host right now, not merely a one-off blip at test start. I checked the ledger (`live-ledger.md`) for this exact signature (`failed to connect to the broker at`, `rpc error: code = Unavailable`) and found zero prior occurrences, so this is a new issue, not a known recurring one, and it shares no root cause with the other failures logged there (e.g. the `TestVMAppPurgeDuringFailover` deadlock or storage-iowait/DHCP issues). I was not able to directly ping/probe the broker host's network path (those diagnostic commands require interactive approval unavailable in this context), so I can't pinpoint whether it's a broker-host outage, a routing/firewall change, or a DNS/IP reassignment — but the evidence clearly points to broker-side/network unreachability rather than anything in EVE or the test.

### TestBootstrapSuite: failure analysis

#### TestBootstrapSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No prior entry matches this exact signature — a gRPC dial timeout to the evetest-broker itself at init, before any device/SDN provisioning begins. This is distinct from all the prior "farfalle"/"pve-kratos" Proxmox-host-contention entries, which occur later in the pipeline (VM creation) and report a healthy or overcommitted *Proxmox* host via `evetest broker status`. Here, `evetest broker status` itself cannot be reached.

###### Root cause

`TestBootstrapSuite` failed at harness `Init`, before any EVE device or SDN was ever provisioned: the harness dialed the evetest-broker gRPC endpoint at `10.208.13.88:50221` and got a 20-second TCP-level `i/o timeout` (09:20:49 → 09:21:09 UTC). Live diagnostics confirm this is not a transient blip that already recovered — right now, `evetest status`, and `evetest broker status` both fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, and `evetest status` reports "No EVE devices found," meaning no VM or SDN was ever created for this test. I could not run raw network probes (ping/nc) to `10.208.13.88` due to tool-permission restrictions, but the fact that every evetest CLI path that needs the broker fails identically indicates the evetest-broker service/host at `10.208.13.88` is currently unreachable from this runner (network partition, broker process down, or broker host down), rather than an EVE/pillar code defect — no pillar code ever ran in this test.

I searched `live-ledger.md` for this exact signature (`failed to connect to the broker`, `10.208.13.88`, port `50221`, broker gRPC dial timeout at init) and found no prior occurrence. The ledger's other broker-host-related entries are a different thing: Proxmox host (`farfalle`/`pve-kratos`) resource contention during VM creation, surfaced later in test execution with `evetest broker status` succeeding and showing CPU/memory/swap figures — here `evetest broker status` itself cannot even connect. This appears to be a new, first-seen failure mode (evetest-broker infrastructure outage), not a recurrence of any previously logged issue, and it does not share a root cause with any other failure already documented in this run's ledger.

### TestControllerFaultsSuite: failure analysis

#### TestControllerFaultsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

`TestControllerFaultsSuite` failed inside `evetest.Init` (harness.go:936) at 01:11:03 — just 20 seconds after the harness started — while trying to establish the initial gRPC connection to the broker at `10.208.13.88:50221`, before any EVE device or SDN was ever created (`evetest status` confirms "No EVE devices found"). This is not a test-logic or device/SDN issue; there's simply no device/SDN artifact to investigate.

Live confirmation: re-running `evetest broker status` from this same host right now reproduces the identical error (`dial tcp 10.208.13.88:50221: i/o timeout`), meaning the broker is still unreachable at the time of this investigation, well after the test itself finished — this is an ongoing network/broker-host connectivity problem, not a transient blip tied to EVE or the test code.

I searched `live-ledger.md` for this signature (`failed to connect to the broker`, `50221`, `i/o timeout.*broker`) and found no prior occurrence — this is not a previously logged recurring issue in the ledger, though it may simply not have been captured there before since it's a pre-device harness/infra failure rather than an EVE test failure. Since there's no PR diff provided for this investigation, I can't assess code-change relevance, and I can't determine from here whether the broker host itself is down, overloaded, or there's a network path problem between this runner and `10.208.13.88` — that would need investigation on the broker host side.

### TestDatastoreSuite: failure analysis

#### TestDatastoreSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

**Root cause:** The suite failed inside the harness's `Init()` (`harness.go:936`), before any EVE device or SDN was actually created — the local Adam controller, image/OCI/SFTP/TFTP servers all started fine by 01:10:37, but the harness's dial to the **broker** (the separate host that runs the device VMs, gRPC at `10.208.13.88:50221`) timed out 20s later with `dial tcp 10.208.13.88:50221: i/o timeout`. This matches the live state: `evetest status` reports "No EVE devices found" (none were ever created), and `evetest broker status` — run independently just now — fails with the *exact same* dial timeout to `10.208.13.88:50221`, confirming the broker host is currently unreachable from this environment rather than this being a one-off blip during that test's startup window. This is an infrastructure/network connectivity problem to the broker, not an EVE code or test-logic bug. I found no prior occurrence of `TestDatastoreSuite` or of this broker-dial-timeout signature anywhere in `live-ledger.md`, so this is not a known/recurring issue — it appears to be new, and there's no other failure in this run to share a root cause with.

### TestDeviceConnectivitySuite: failure analysis

#### TestDeviceConnectivitySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

This confirms the full picture: the test never got past harness initialization — it set up local services (Adam, image server, etc.) fine, but the 20-second dial to the external VM-provisioning broker at `10.208.13.88:50221` timed out before any EVE device or SDN was ever created. `evetest status`/`evetest broker status` run live, right now, fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, confirming the broker is still unreachable from this session at this moment, not just a transient blip during the test.

**Root cause:** This is an infrastructure/connectivity failure to the evetest broker (the VM-provisioning backend), not a bug in EVE/pillar code or the test itself — the failure occurred entirely within `evetest.Init`/`harness.go:936` before any EVE device or SDN was provisioned (`evetest status` currently reports "No EVE devices found"), so there's no pillar-side state to investigate. This does not share a root cause with the other failures logged in the ledger (those were all post-provisioning issues — wedged resolvers, vTPM RPC stalls, Proxmox storage-lock contention, PNAC/DPC races — occurring after a device/VM existed); this one never got that far. A text search of the ledger for the exact signature ("failed to connect to the broker", the `50221` port, `Unavailable`/`dial tcp` broker-dial errors) found no prior match, so this is not a previously logged/known recurring issue — it appears to be a new, one-off (or newly-starting) broker-reachability problem.

### TestHardwareSuite: failure analysis

#### TestHardwareSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

I have enough evidence now. Let me summarize the findings.

###### Root cause

This is an environment/infrastructure connectivity failure, not an EVE or test-code bug. `TestHardwareSuite` failed during harness initialization — before any EVE device was onboarded (`evetest eve info` confirms "no EVE devices are currently onboarded", and `evetest status` shows "No EVE devices found") — while dialing the hardware broker at `10.208.13.88:50221`, which timed out after ~20s (`01:09:47` setup → `01:10:07` failure). Critically, `evetest broker status`, run live just now from this same runner, fails/hangs against that exact same address, confirming the broker host is currently unreachable from here right now, not a transient blip at test start. I checked `evetest broker --help`: this command talks directly to the broker and needs no running evetest instance, so its failure isolates the problem to network reachability between this CI runner and the hardware broker host, independent of EVE/SDN state (consistent with no devices/SDN ever having been created for this run). I searched `live-ledger.md` for "failed to connect to the broker", "10.208.13.88", and "TestHardwareSuite" and found no prior occurrences — this is not a known/recurring issue in the ledger, it appears to be new. It also doesn't share a root cause with the other prior ledger entries I found (storage I/O contention and a stuck image-resolve goroutine), which were EVE-side issues on already-running devices, unlike this pre-device broker-dial timeout.

### TestKubeRegistrationSuite: failure analysis

#### TestKubeRegistrationSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened at the very start of the suite, before any SDN or EVE device was even created: the harness came up (Adam/image-server/OCI-registry all listening by `01:11:54`), then at `01:12:14` — exactly 20s later — it failed with `dial tcp 10.208.13.88:50221: i/o timeout` while trying to reach the evetest-broker. `evetest status` confirms **no EVE devices were ever created** for this run, and running `evetest broker status` live, right now, reproduces the identical `dial tcp 10.208.13.88:50221: i/o timeout` error — so the broker at `10.208.13.88:50221` is still unreachable from this environment well after the original failure, not a one-off blip at test start.

This points to a broker-side/network-infra problem (broker process down, host unreachable, or a firewall/routing issue) rather than anything in EVE or the test itself — since the failure occurred before SDN or any device was instantiated, there's no device/SDN state to investigate, and nothing else in tonight's run shares this root cause (no other suite's artifacts were touched).

I searched `live-ledger.md` for this exact signature (`failed to connect to the broker`, `i/o timeout` dialing a broker address) and found no prior occurrence — this is not a previously logged/recurring issue; it appears to be new tonight.

No PR diff was supplied for this investigation, so I'm omitting a RELATED verdict.

### TestLPSSuite: failure analysis

#### TestLPSSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure happened before any EVE device or SDN was ever provisioned: `harness.go:930-936` shows evetest dials the remote `evetest-broker` (`Connect()` RPC) as its very first setup step, and that dial failed with a low-level TCP `i/o timeout` to `10.208.13.88:50221` — not a gRPC-level rejection (refused/unavailable-from-server), which would normally fail fast, but a silent, un-acked connection attempt, typical of the broker host being down or unreachable on the network rather than just slow. This happened only ~20s after harness startup, well inside the 5-minute `brokerConnectTimeout` budget, so it's not a budget-exhaustion/slowness issue — the dial itself never got a response.

Live confirmation: re-running `evetest broker status` and `evetest status` right now reproduces the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, so the broker is still unreachable at the time of this investigation, not a one-off blip during the test. `evetest eve info` confirms "no EVE devices are currently onboarded," consistent with the failure occurring entirely at the broker-connect stage, before any Proxmox VM provisioning, pillar, or zedbox code ever ran.

This is a different infra symptom than the broker-host (`farfalle`) issues repeatedly logged in the ledger (ZFS storage-lock timeouts on `qmcreate`, Proxmox-API `broken pipe` uploads, memory/swap overcommit) — those all occur *after* a broker connection is already established, during VM creation/upload. A search of the ledger found no prior occurrence of this specific "failed to connect to the broker ... i/o timeout" signature at `10.208.13.88:50221`, so this looks like a new failure mode: the evetest-broker service/host itself being unreachable, rather than a recurrence of the known `farfalle` Proxmox-contention pattern. No PR diff was supplied for this investigation, so no relatedness verdict is given.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000739782s (excluding download) waiting for app "cc13642f-de62-43b4-aeef-f42c376250a8" (acl-app-2) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

The stuck app's content tree (`6d24b26f-c7f7-4375-b6b5-1947094f8395`, `acl-app-2-image`) is permanently wedged in `RESOLVING_TAG` (`State:101`, empty `ContentSha256`) — confirmed live on `edge-dev`. Logs show `volumemgr` published a `ResolveConfig` for it at 01:28:22.305, `downloader`'s `resolveHandler` picked it up at 01:28:22.435, and it fired `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` at 01:28:22.447 — but that goroutine never logged completion, error, or retry afterward (no further `checkAndUpdateResolveConfig`/`ResolveStatus` for that datastore ID in the following ~8 minutes), and `/run/downloader/ResolveStatus/` on the device has no entry for it. `zedbox` (pid 2919) is alive and not watchdog-tripped, so this is a wedged goroutine, not a crash, and the concurrently-requested sibling resolve for `acl-app-1` (same image, same registry, issued the same second) completed normally and reached `LOADED`/`RUNNING`. A direct curl from the device to the same SDN registry responds instantly (404 in 0.29s), ruling out a dead/overloaded registry, and `resolveimg.go`/`syncop.go` on this branch still have no `"context"` import, i.e. still no deadline on the OCI tag-resolve HTTP call.

This is the exact signature already extensively documented in `live-ledger.md` for `TestLocalNetInstanceACLsWithFlowLog` (and the sibling `TestFlowLog`): one of two concurrent registry resolve calls wedges forever with no timeout, stalling the app in `RESOLVING_TAG` until the 5-minute test timeout. It's first recorded 2026-11-15, and has recurred on at least 7 prior nightly runs (most recently 2026-11-28, run #68, against this identical test/mechanism) — this is a known, long-standing, unfixed bug, not a new regression. The broker host is moderately loaded (8% CPU, 86% VM memory assigned, negligible swap, 20/21 VMs running) but not clearly overloaded, so infra contention doesn't look like the primary driver here.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker host is healthy (2% CPU, no meaningful swap pressure, 40% VM memory assigned) — rules out infra contention.

Root cause: this is the same long-standing, known deadlock in `TestVMAppPurgeDuringFailover` documented extensively in the ledger (first identified 2026-11-15/19, recurring on nearly every nightly run since, most recently 2026-12-08). After the DNID node `edge-dev1` is powered off for the failover scenario (confirmed `NotReady` via live `kubectl get nodes`, while `edge-dev2`/`edge-dev3` are both `Ready`), `zedkube.checkAppsStatus` on `edge-dev3` permanently reports the app (UUID `a77c985e-757f-4e61-a52c-a4d17da50662`) as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, with identical old/new status — the failover designation never flips, so no domain config is ever handed down and no VMIRS/VMI/pod is ever created. Live `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` confirms "No resources found," exactly matching the test's "found []" assertion. The broker host is healthy, ruling out environmental causes. This is purely a known, unfixed, recurring EVE bug in the zedkube/zedmanager failover-designation logic, not a new regression — no PR diff was provided for this investigation.

### TestNodeClusterSuite: failure analysis

#### TestNodeClusterSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened at harness startup, before anything EVE-related existed — `evetest eve info` confirms **no EVE devices were ever onboarded** and `evetest sdn status` confirms the **SDN client was never even initialized**. The stack trace shows it failed inside `evetest.Init` (`harness.go:936`), 20 seconds after Adam/image-server startup, while dialing the broker's gRPC endpoint — a pure TCP-level `i/o timeout`, meaning no connection was ever established (not a slow RPC response).

Critically, `evetest broker status` run live, right now, against the *same* broker address (`10.208.13.88:50221`) **also fails with the identical `i/o timeout`**, confirming this isn't a stale/one-off blip from the test's init window — the broker is still unreachable from this runner at the time of investigation. This points to an infra-level problem (broker process down, network partition, or firewall/routing issue between this runner and `10.208.13.88`) rather than anything in EVE or pillar code.

I searched `live-ledger.md` for this exact signature (`failed to connect to the broker`, `i/o timeout` on port `50221`) and found zero prior occurrences — this is a new/first-seen failure mode, not a known recurring issue. It also doesn't share a root cause with anything else in tonight's run, since no EVE device or SDN ever came up to exhibit any device-side symptom.

I could not determine *why* the broker is unreachable (its own process/host health, network ACLs, etc. are outside what's visible from this side), so I can't go further than identifying it as broker-side/network infra unavailability.

### TestPortScanSuite: failure analysis

#### TestPortScanSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The suite failed immediately, before any EVE device or SDN was even provisioned: Adam/image/OCI/SFTP/TFTP servers started fine locally by 01:09:38, but the very next harness step — requesting device VMs from the broker — timed out after 20s with `dial tcp 10.208.13.88:50221: i/o timeout` at 01:09:58 (gotest.json, harness.go:936). This is a pure broker-connectivity failure, not an EVE/pillar or SDN issue; no device ever came up (adam-db/adam-stdout show no device registered).

I confirmed this live: running `evetest broker status` myself right now against the same broker (10.208.13.88:50221) fails with the identical `Unavailable ... i/o timeout` error, meaning the broker host/process is currently unreachable for every client, not just this test's session — this points to an infrastructure-level outage (broker down, network partition, or broker overloaded to the point of not accepting new gRPC connections) rather than anything specific to this suite's code or EVE itself.

This does not match the ledger's prior recurring failures, which were all late-stage `WaitForClusterNodeIsReady`/kubevirt resource-contention timeouts on a specific test VM after a device had already booted. A broker-unreachable failure this early in harness setup has not appeared in the ledger before, so this looks like a new, distinct symptom — likely a broker-host/network outage — rather than a repeat of the known kubevirt bring-up contention issue.

No PR diff was given, so no RELATED line.

### TestStorageSuite: failure analysis

#### TestStorageSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Confirms "No EVE devices found" — the suite never got far enough to even start setting up a device/SDN before failing. Both the test's own attempt and my own `evetest broker status` check (run minutes later, independently) hit the identical `10.208.13.88:50221 i/o timeout` error, so the broker is still unreachable right now, not just at test-start time.

**Root cause:** This is a pure test-infrastructure outage, not an EVE/pillar bug. The suite's gRPC harness came up fine locally (Adam, image/OCI/SFTP/TFTP servers all started normally at 01:11:17), but the very first call out to the evetest-broker at `10.208.13.88:50221` (the Proxmox-side orchestrator that provisions device/SDN VMs) timed out after 20s with a TCP dial timeout — no EVE device or SDN was ever created ("No EVE devices found"), so there's no device/pillar state to inspect for this failure. I independently re-ran `evetest broker status` just now and got the exact same `dial tcp 10.208.13.88:50221: i/o timeout`, confirming the broker is still down/unreachable at the network level rather than this having been a transient blip. I did not find this specific "failed to connect to the broker" signature anywhere in `live-ledger.md`, so this does not appear to be a previously-seen recurring issue — it looks like a new broker/network-connectivity problem (broker process down, host down, or a firewall/network partition between this runner and `10.208.13.88`) rather than a repeat of any known EVE bug, and it shares no root cause with other entries in tonight's run since none of them involve a broker-connection failure.

### TestTelemetrySuite: failure analysis

#### TestTelemetrySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure happened at harness startup, before any EVE device or SDN was created ("No EVE devices found") — the harness dialed the broker's gRPC endpoint at `10.208.13.88:50221` 20 seconds after listening on its own local port, and that dial hit `i/o timeout`. This isn't specific to `TestTelemetrySuite` or any pillar/test code: running `evetest broker status` live right now fails with the exact same error (`dial tcp 10.208.13.88:50221: i/o timeout`), confirming the broker host itself is currently unreachable from this runner, not just transiently busy when the test started.

This is a pure infrastructure connectivity failure (broker down or network-partitioned), occurring before the test could do anything device-related, so it shares no root cause with the Longhorn/kernel-panic/resolver-hang/zedkube-deadlock failures documented elsewhere in the run history. I searched `live-ledger.md` for this exact signature ("failed to connect to the broker", "dial tcp ... i/o timeout" at this stage) and found no prior occurrence — all past broker-host mentions are "broker is healthy, ruling out infra contention" checks for a different, already-running test, not the broker being completely unreachable at harness init. This therefore appears to be a new/first-seen failure mode, not a known recurring issue. Since the broker itself can't be reached, I can't ssh or query the device/SDN for further corroborating evidence — this needs investigation from the broker host side (is the `evetest-broker` process up, network/firewall state) rather than from the EVE device.

### TestUpgradeSuite: failure analysis

#### TestUpgradeSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Only this one suite's artifacts are present here, so no sibling suites in this run share the issue. This has enough evidence to conclude.

**Root cause:** This is a pure broker-connectivity/infra failure, not an EVE/pillar bug. The harness started fine (Adam, image/OCI/SFTP/TFTP servers all came up at 01:21:20), but 20s later it failed with `failed to connect to the broker at 10.208.13.88:50221: ... dial tcp 10.208.13.88:50221: i/o timeout` — before any EVE device VM was ever requested (`evetest status` confirms "No EVE devices found"). Re-running `evetest broker status` live right now reproduces the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, so the broker at that address is still unreachable at the time of this investigation, not just transiently at 01:21:40 — this rules out a one-off blip and points to the broker host/process itself being down or a network path to it being broken. I searched `live-ledger.md` for this exact signature ("failed to connect to the broker", `50221`, this `dial tcp ... i/o timeout` pattern) and found no prior occurrence, so this is a new/first-seen failure mode, not a known recurring issue. Since the failure occurs entirely within evetest's own harness/broker-dialing code before any EVE device exists, it is unrelated to pillar or any EVE-side device/test logic.

## [2026-12-08 -- 0.0.0-17.0-stable-948702fc (run #118)](https://github.com/lf-edge/eve/actions/runs/47958739755)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/118/)

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms the exact same signature as the ledger's prior occurrences — same permanently-stuck `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` loop with app UUID `81149654-b7a0-45dc-bc45-adf93db7bc0a`. No PR diff was given here, so I'll omit the RELATED line.

**Root cause:** This is the identical, long-standing `TestVMAppPurgeDuringFailover` deadlock documented in the ledger on at least 21 prior nights (first identified 2026-11-15/2026-11-19, recurring on nearly every run since, most recently 2026-12-06 and 2026-12-07). Live evidence matches exactly: after DNID node `edge-dev1` was powered off (now `NotReady`), `zedkube.checkAppsStatus` / `zedmanager.getKubeAppActivateStatus` on `edge-dev3` permanently loop reporting app `81149654-b7a0-45dc-bc45-adf93db7bc0a` as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` / "not designated" for the full duration, so `publishAppInstanceStatus` stays suppressed and no domain config is ever handed to `domainmgr` — `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` confirms "No resources found," exactly matching the test's "found []" assertion, while `edge-dev2`/`edge-dev3` are both `Ready` in `kubectl get nodes` (cluster itself is healthy). The broker host is healthy (4% CPU, no swap pressure beyond 0.6GiB, 48% VM memory assigned), ruling out infra contention. This is a known, unfixed, recurring issue — not a new regression — with no code change involved since no PR diff was supplied for this investigation.

### TestNodeClusterSuite: failure analysis

#### TestSingleNodeCluster

##### Failure

```
timed out after 10m0.000483164s (excluding download) waiting for app "69703475-7cda-48f6-a2d7-30efb5aa4f1f" (container-app) on device "edge-dev" to reach RUNNING state (last state: INITIAL)
```

##### Claude's conclusion

###### Root cause

`TestSingleNodeCluster`'s app `container-app` never leaves `INITIAL` because `edge-dev`'s own Longhorn stack never becomes ready, and that in turn blocks `volumemgr`: pillar logs show `handleCreate` fired for the app at `01:28:15`, but `zedmanager`'s `doUpdate` immediately and permanently logs `"waiting for snapshot"` because `ctx.snapshotsRestored` is never set — which only happens once `volumemgr` gets past its `kubeapi.WaitForKubernetes(..., WaitForLonghorn: true)` gate (logged as `"volumemgr run: wait for kubernetes"` at `01:27:01`, with no subsequent `"kubernetes node ready"`/error line ever logged). Live `kubectl` on `edge-dev` confirms why: the single Longhorn `instance-manager-132eb732a4724d4d2cd1dcd7f0f76611` pod has been stuck in an unbroken create→error→delete crash loop (~every 3 seconds) continuously since `01:27:39` (right after boot) through the time of investigation, with `longhorn-manager` logging `"Deleting instance manager pod ... since ... setting is not synced (true)"` on every cycle — so the instance manager (and therefore any volume attach/provisioning) never comes up, and no downstream volumemgr/zedmanager progress is possible. The broker host (`pve-kratos`) is healthy (18% CPU, no swap, 75% VM memory assigned), ruling out infra contention as the cause. I searched `live-ledger.md` for this signature (`setting is not synced`, this instance-manager crash loop, `TestSingleNodeCluster`) and found no prior occurrence — this does not match any previously logged root cause in the ledger, so it appears to be a new/first-seen failure mode rather than a known recurring issue. I could not determine *why* the Longhorn setting-sync check fails here (that logic lives inside the vendored Longhorn container image, not in this repo), so I can't go further than identifying the crash loop as the proximate blocker.
#### TestThreeNodesCluster

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
Device "edge-dev2": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

Confirmed — both devices hit the identical `switchdev_deferred_process_work` softlockup panic.

###### Root cause

Both `edge-dev1` and `edge-dev2` suffered a genuine kernel panic, not a test-harness timing issue: the serial console shows an identical softlockup call stack on both devices — CPU stuck in `switchdev_deferred_process_work` → `virtnet_poll`/`receive_buf` → `intel_iommu_tlb_sync`/`cache_tag_flush_range` (Intel IOMMU TLB-flush path under virtio-net RX), ending in `Kernel panic - not syncing: softlockup: hung tasks` (tainted `SOFTLOCKUP`) at guest uptime ~400s (edge-dev1) and ~460s (edge-dev2). Each panic triggered a kdump capture (the characteristic early-boot `mdev`/`udevd` OOM-killer storm seen right after is just the resource-starved crash kernel, not a separate bug) followed by a full reboot — edge-dev2's reboot landed at harness time 02:12:31 and edge-dev1's at 02:19:41, exactly matching the two "expected 0 reboot(s) but observed 1" failures while the harness was waiting for the 3-node cluster to become ready. `evetest broker status` shows the host (`pve-kratos`) healthy (10% CPU, no swap, 74% VM memory committed), ruling out infra contention.

This is the same root cause already investigated earlier in this run (recorded in `live-investigation.md` describes a different, unrelated `TestSingleNodeCluster`/Longhorn stall, so it does *not* share root cause with that one) — but per `live-ledger.md`, this exact `switchdev_deferred_process_work` IOMMU/virtio-net softlockup-panic signature against `TestThreeNodesCluster` was already logged earlier in tonight's run, and the identical call stack was first recorded on 2026-12-03 (run #93) against a different test. The ledger explicitly notes it has now recurred on two consecutive nightly runs and at least three times within tonight's run alone across different devices/tests — this is a known, actively-recurring EVE kernel/IOMMU/virtio-net driver bug, not a new one.
#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev3": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

This is a confirmed match — identical `switchdev_deferred_process_work` → `virtnet_poll` → bridge/netfilter → TCP RX softlockup panic call stack to the one already investigated earlier in this run on `edge-dev1`/`edge-dev2` in `TestThreeNodesCluster`. edge-dev3 panicked at guest uptime 452s (boot started 03:23:41, panic ~03:31, kdump captured, reboot completed ~03:42:16), triggering the exact same "expected 0 reboot(s) but observed 1" failure pattern.

Root cause: `edge-dev3` suffered the same genuine kernel panic already documented in `live-investigation.md` for `TestThreeNodesCluster` — CPU#3 soft-locked for 22s inside `switchdev_deferred_process_work` (bridge switchdev deferred-processing workqueue), with the call stack running through `virtnet_poll → napi_gro_receive → __netif_receive_skb_core → br_handle_frame* → tcp_v4_rcv → tcp_data_queue → _raw_spin_unlock_irqrestore`, ending in `Kernel panic - not syncing: softlockup: hung tasks` (tainted `SOFTLOCKUP`). This is the identical bridging/virtio-net/IOMMU-adjacent softlockup signature already seen twice earlier tonight (`edge-dev1`, `edge-dev2` in `TestThreeNodesCluster`), so this failure shares the same root cause as that earlier investigation in this run, not a separate bug. Per `live-ledger.md`, this exact `switchdev_deferred_process_work` softlockup-panic signature was first recorded 2026-12-03 (run #93) and has now recurred across multiple nightly runs and multiple devices/tests within tonight's run alone (`TestThreeNodesCluster` twice, now `TestTieBreakerCluster`) — this is a known, actively-recurring EVE kernel/networking (bridge+virtio-net) bug, not a new regression specific to tonight's code changes.

## [2026-12-07 -- 17.0.2-rc1 (run #113)](https://github.com/lf-edge/eve/actions/runs/47726076003)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/113/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000794763s (excluding download) waiting for app "86469883-525b-494c-965a-bd94da0a4c14" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (21% CPU, no swap, 76% VM memory assigned — normal nightly load), ruling out infra contention.

**Root cause:** The content tree for `flowlog-test-app`'s image (`lfedge/evetest-ubuntu-ctr:1.0`, content ID `9556b038-a45a-4c82-831b-40fbd84eec88`) is permanently stuck at `State:101` (RESOLVING_TAG) with empty `ContentSha256`/`Error`, and `/run/downloader/ResolveStatus/` on `edge-dev` has no live entry for it (only a stale `restarted` marker) — the resolver goroutine hung before ever publishing a `ResolveStatus`. `zedbox` (pid 2910) is alive and not watchdog-tripped, confirming a hang rather than a crash, and `resolveimg.go`/`syncop.go`/`resolveconfig.go` on `17.0-stable` still lack a `"context"` import, so the OCI tag-resolve HTTP call still has no deadline — the exact signature already documented repeatedly in the ledger. This is a well-known, long-recurring issue on `17.0-stable` for this test, first logged 2026-11-15 and recurring on at least seven subsequent nights (most recently 2026-12-05 and 2026-12-06); tonight's failure matches that same unfixed root cause exactly, not a new regression. The broker host is healthy, so this isn't infra starvation either.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMIRSStrandedReplicasRecovery

##### Failure

```
timed out after 20m0.000270834s (excluding download) waiting for app "3e928b53-19a3-42e6-b667-a70a0b6653b8" (vmirs-chaos-app) on device "edge-dev" to reach RUNNING state (last state: BOOTING)
```

##### Claude's conclusion

###### Root cause

The test's own `edge-dev` device suffered an **unplanned mid-deployment reboot**: the harness log shows the device flip `ONLINE → SUSPECT` at 01:18:46 while the app config was still sitting in `INITIAL` (i.e. the device had gone silent), then `SUSPECT → ONLINE` at 01:25:35 with a new boot time of 2026‑12‑07T01:24:43Z — a full, unplanned reboot in the middle of the 20‑minute wait. Live `evetest eve info` confirms `lastRebootReason: "Unknown reboot reason - power failure or crash - at 2026-12-07T01:25:24Z"`, and the console log shows no kernel panic/softlockup message at all — it simply shows hundreds of `mdev invoked oom-killer` / `Out of memory: Killed process … (mdev)` cycles during early-boot udev/mdev coldplug (kernel uptime ~20–114s), then the console goes straight back to UEFI/GRUB with no shutdown trace, i.e. the box went silent mid-OOM-storm and hard-reset. Because of that reboot, the app's whole install pipeline (RESOLVING_TAG → DOWNLOAD → LOADING → CREATING_VOLUME → INSTALLED → BOOTING) only started over again at 01:27:01, leaving no margin before the 20‑minute deadline at 01:28:39; live `kubectl`/`app-info` show the VMIRS/VMI/pod actually came up fine and the app reached `RUNNING` about 14 seconds after the test gave up, so this was a timing casualty of the reboot, not a stuck app. Broker host is only 17% CPU with no swap (77% VM memory assigned, 67/72 VMs running), so this isn't an infra-overcommit cause.

This does **not** match the one prior ledger entry for this exact test (2026-12-03, run #93), which was a genuine `switchdev_deferred_process_work` IOMMU/virtio-net kernel softlockup panic — a different, explicit panic signature. It does, however, match the mechanism the ledger separately documented for `TestClusterPVCRedownload` on 2026-12-05: a "chronic early-boot mdev/udev-coldplug OOM-killer storm" (noted since 2026-12-03 as usually self-resolving background noise) that occasionally becomes fatal on a normal boot with the same `"Unknown reboot reason - power failure or crash"` signature and no panic trace. So this is a recurrence of that known, still-unfixed boot-time OOM-storm issue (first flagged 2026-12-03, confirmed fatal once before on 2026-12-05 against a different test) — this is its first observed fatal occurrence against `TestVMIRSStrandedReplicasRecovery` specifically, not a brand-new bug.
#### TestDNIDandBackupDNID

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev2")
```

##### Claude's conclusion

###### Root cause

`edge-dev2` suffered a genuine kernel-level softlockup panic during its first-boot cluster bootstrap: console output shows CPU#3 stuck for the watchdog interval inside an IOMMU TLB-flush path under virtio-net RX processing (`cache_tag_flush_range` → `intel_iommu_tlb_sync` → `__iommu_dma_unmap` → `vring_unmap_one_split` → `virtnet_poll`, with `kube-init` as the victim comm), escalating to `Kernel panic - not syncing: softlockup: hung tasks` at kernel uptime ~348s, followed by a kdump capture and hard reboot (confirmed: fresh kernel boot at 01:43:02, `uptime -s` matching, no OOM-killer involvement this time). That reboot forced `kube-init` to restart the entire first-boot sequence from scratch at 01:43:29. On the retry, KubeVirt and Longhorn pods never stabilized (`kubevirt` restarts climbing to 26+, Longhorn's instance-manager permanently stuck "starting", explicit "no progress for 5m0s" log lines), so `edge-dev2` never reached the point where `kube-init` fires the single→cluster transition that `edge-dev1`/`edge-dev3` both completed successfully around 01:46 — `evetest cluster info` confirms only `edge-dev1` and `edge-dev3` ever appear in any node's cluster view, `edge-dev2` is absent from both, exactly matching the test's "device edge-dev2" timeout.

This is **not** the same root cause as the earlier failure already investigated in this run (`TestVMIRSStrandedReplicasRecovery`'s reboot, which showed no panic trace at all — a plain early-boot OOM-killer storm). It **is**, however, an exact match (identical call stack) to a well-known, recurring issue documented extensively in the ledger: the same `cache_tag_flush_range`/`intel_iommu_tlb_sync`/`virtnet_poll` IOMMU/virtio-net softlockup panic first seen 2026-12-03 (run #93) and reproduced multiple more times on 2026-12-04 against different devices/tests. This is the first observed instance of this panic signature causing `TestDNIDandBackupDNID`/`TestNodeClusterResilienceSuite`'s "cluster nodes not ready" failure specifically, but it is a continuation of a long-standing, unfixed kernel networking-driver reliability bug, not a new regression.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This is a very clean, exact match to the known recurring deadlock pattern. Sufficient evidence confirmed. No PR diff was given, so I'll skip the RELATED line.

###### Root cause

`TestVMAppPurgeDuringFailover` failed for the exact same reason it has failed in this ledger 20 times since 2026-11-15/19: after DNID node `edge-dev1` is powered off for the failover scenario (it's currently `NotReady`/`EVE_DEVICE_STATE_SUSPECT`), `zedkube.checkAppsFailover`/`checkAppsStatus` on `edge-dev3` permanently loop reporting app `9086a4fc-0762-4521-8475-ecbeb64f2346` (`failover-purge-app`) as `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` — the failover-designation logic never flips, so no new domain config is ever handed down and no VMIRS/VMI/pod is ever created. Live `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` confirms "No resources found," exactly matching the test's "found []" assertion, while `kubectl get nodes` shows the cluster itself is otherwise healthy (edge-dev2/edge-dev3 Ready, edge-dev1 NotReady as expected from the power-off). This is the identical `zedkube`/`zedmanager` failover-designation deadlock already investigated for this exact test in this run's ledger — same app UUID pattern, same log signature, same "designation never flips" mechanism — and it does **not** share a root cause with the other two failures already investigated in this run (the OOM-storm reboot and the IOMMU/virtio-net softlockup panic), which are unrelated kernel/boot issues. Per the ledger, this is a long-standing, still-unfixed, recurring failure first identified 2026-11-15/2026-11-19 and recurring on nearly every nightly run since (20 prior ledger entries) — not a new regression.

### TestNodeClusterSuite: failure analysis

#### TestTieBreakerCluster

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

###### Root cause

`edge-dev1` suffered a genuine hard reset during the initial k3s-bootstrap wait (it went `ONLINE→SUSPECT` at 02:40:13 and came back `ONLINE` at 02:46:59 with `restartCounter 0→1`, `lastRebootReason: "Unknown reboot reason - power failure or crash"`), which is purely why the harness failed on reboot-count at `Close()` — every tie-breaker-specific checkpoint in the test itself (designation agreement, workload exclusion, drain, app placement) passed cleanly afterward. Live `console-output` confirms the mechanism: starting at kernel uptime ~99s (right at udev/mdev coldplug), `mdev`/`udevd` repeatedly invoke the OOM-killer in an unbroken loop (200+ occurrences) that never self-resolves, matching the 02:35:04→02:46 gap in newlog uploads, and the device then goes straight to a fresh GRUB boot with no panic/oops/sysrq text in between — i.e. an external hard reset with no persisted `/persist/kcrashes` data, not a captured kernel panic. This is a known, recurring issue per `live-ledger.md`: the identical chronic mdev/udev-coldplug OOM-killer storm was first noted as usually-benign on 2026-12-03 (run #93), turned fatal with this exact "Unknown reboot reason - power failure or crash" signature on 2026-12-05 (`TestClusterPVCRedownload`), and the same unexplained-hard-reset-of-edge-dev1-during-cluster-ready-wait pattern (no panic, no kcrash, same test phase) was separately logged on 2026-12-04 for `TestKubeRegistrationClusterSetup`. `TestTieBreakerCluster` itself has no prior ledger entry, so this is the first time this specific test has hit the bug, but the underlying root cause is the same long-standing, unfixed early-boot OOM issue, not a new regression. `evetest broker status` currently shows the host moderately loaded (38% CPU, no swap, 73% memory committed) but that's present-state only and doesn't by itself explain a crash that happened ~20 minutes ago.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.000214667s (excluding download) waiting for app "7793446e-7728-4d65-aaf1-816aaf0cb1ed" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: BOOTING)
```

##### Claude's conclusion

###### Root cause

The app (`upgrade-test-app`, `7793446e-...`) was not actually stuck — live state shows it reached `RUNNING` at `01:44:52 UTC`, just **~1 second after** the test's 10-minute deadline fired (`01:44:51.561`, last state `BOOTING`). `kubectl get pods -A` right now shows `virt-launcher-upgrade-test-app-...` `3/3 Running`, and the whole kubevirt/CDI/longhorn/csi stack on `edge-dev` is only ~8–13 minutes old with several pods showing 1-2 restarts a few minutes ago — consistent with this being the device's very first boot (`boot time 2026-12-07T01:29:37Z`, no second reboot logged anywhere in this test's output), i.e. a cold single-node k3s/kubevirt/longhorn bootstrap that simply took the full ~15 minutes (app wait started `01:34:40`, hit `CREATING_VOLUME` at `01:41:16`, `INSTALLED` at `01:44:13`) to converge, missing the fixed 10-minute window by essentially nothing.

This is the same long-recurring `TestEVEUpgradeKubevirtToKubevirt` signature the ledger documents going back to 2026-11-19 and recurring repeatedly since, most recently the night before (2026-12-06), where the identical pattern was seen (app timing out in `BOOTING`/`CREATING_VOLUME` and recovering moments after the 10-minute deadline). The difference from last night's instance is the trigger: last night it was reconvergence after the post-baseos-upgrade reboot, whereas tonight's timeout occurred during the *initial* cold-start of the kubevirt/CDI/longhorn stack (no baseos upgrade had even been applied yet) — same underlying bottleneck (this stack doesn't reliably finish converging inside the test's fixed 10-minute budget), just a different stage of the test hitting it. The broker host (`pve-kratos`) is at 25% CPU, 76% of RAM assigned to 62/68 running VMs, no swap — plausibly contributing nightly contention but not an outright overload, so this looks like the same known, unfixed timing-margin issue rather than a new regression.

## [2026-12-06 -- 17.0.2-rc1 (run #108)](https://github.com/lf-edge/eve/actions/runs/47590746685)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/108/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000055674s (excluding download) waiting for app "445023a3-9ff7-4d54-9eba-39b493add369" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host at 92% of RAM assigned to VMs with 26% CPU used and some swap — not obviously starved, consistent with a code-level hang rather than infra contention, matching the ledger's prior conclusion.

Root cause: Content tree `113690d3-3151-42c5-922b-354d9738f307` for image `lfedge/evetest-ubuntu-ctr:1.0` is stuck in `State:101` (RESOLVING_TAG) with empty `ContentSha256`/`Error`, and `/run/downloader/ResolveStatus/` on the device has no live entry for it (only a stale `restarted` marker) — the resolver goroutine hung before ever publishing a `ResolveStatus`. `zedbox` (pid 2890) is alive and not watchdog-tripped, and `resolveimg.go`/`syncop.go`/`resolveconfig.go` on `17.0-stable` still lack a `"context"` import, so the OCI tag-resolve HTTP call still has no deadline — the exact signature documented repeatedly in the ledger. The broker host shows 92% of RAM committed to VMs but moderate CPU/swap, so this doesn't look like environment starvation. This is a well-known, long-recurring issue on `17.0-stable`, first logged 2026-11-15 and recurring on at least six subsequent nights (most recently 2026-12-05) — today's failure matches that same root cause exactly, not a new regression.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Broker host is healthy (17% CPU, no swap pressure), so this isn't an infra flake.

###### Root cause

This is the same long-standing `zedkube`/`zedmanager` failover-detection deadlock that has recurred in `TestVMAppPurgeDuringFailover` on nearly every nightly run since it was first identified on 2026-11-15/2026-11-19. Live evidence on `edge-dev3` confirms it exactly: after DNID node `edge-dev1` was powered off (02:35:57) and the purge issued (02:45:21), `kubectl get vmirs,vmi,pods -n eve-kube-app` returns zero resources on both `edge-dev2` and `edge-dev3`, while `zedbox` (pid 2986) is still looping live, well past the 900s timeout — `zedkube.checkAppsStatus` permanently reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` for app `ec795e0c-3562-4ce2-9f27-8c3046991450`, `zedmanager.getKubeAppActivateStatus` logs `not designated, onTheDevice false`, and `publishAppInstanceStatus` is permanently "suppressed" — so no new-generation domain config is ever handed to `domainmgr` and no VMIRS is ever created, exactly matching the test's "found []" assertion. `evetest broker status` shows the host healthy (17% CPU, no swap in use), ruling out infra/resource contention. The other two tests in this run (`TestDNIDandBackupDNID`, `TestVMIRSStrandedReplicasRecovery`) are unrelated and not implicated here. This is a known, unfixed, recurring issue — not a new regression.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.000410962s (excluding download) waiting for app "481db997-36c7-41b8-bf9c-cebe9e3125c8" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

The failing device shows the app actually recovering just after the test gave up. `evetest eve app-info` shows `upgrade-test-app` state went `CREATING_VOLUME` at 02:24:50 (confirmed in `gotest.json`), the test's 10‑minute wait expired at 02:27:14, and live inspection moments later (~02:28) shows the node's kubelet only restarted ~2m51s earlier ("Starting kubelet" event), i.e. the post-baseos-upgrade reboot. Nearly every control-plane pod across `cdi`, `kubevirt`, and `longhorn-system` namespaces shows exactly one restart ~2m40s ago (the same reboot), and the PVC → Longhorn volume → CDI-upload → VMI chain for this app only finished provisioning in the last 13–93 seconds, with the app's VMI now `Running` and `virt-launcher` pod `Ready`. So the whole kubevirt/CDI/longhorn stack had to re-converge after the post-upgrade reboot, and that re-convergence finished only a little over a minute past the 10-minute deadline — the app wasn't actually stuck, it was just slow to come back up.

`evetest broker status` shows the Proxmox host (`pve-kratos`) at only 8% CPU, no swap use, and plenty of free memory, so this doesn't look like gross host starvation, though 53/60 VMs are running concurrently which is typical nightly contention on this single-node k3s re-bootstrap path.

This is a well-known, long-recurring issue for exactly this test: the ledger documents the identical pattern (`TestEVEUpgradeKubevirtToKubevirt` timing out at the 10-minute `RUNNING` wait right after a post-upgrade reboot, with the app recovering shortly afterward) going back to first occurrence on 2026-11-19, and recurring repeatedly since (e.g. 2026-11-20, 24, 25, 29, 30, and multiple nights in early December) — the specific stalled component varies night to night (virt-api webhook unreachable, longhorn engine/CSI convergence, CDI-uploadproxy 503s), but the underlying mechanism is the same: the kubevirt/CDI/longhorn stack doesn't reliably finish reconverging within 10 minutes after the device's post-upgrade reboot. This failure does not share a cause with the other two tests in this run (`TestEVEUpgradeKVMtoKVM` and `TestEVEUpgradeKVMtoKVMWithOCIDatastore`), which both passed cleanly.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for app "c17d9176-f2e7-4969-b2a6-822c1bc3c8b7" to be scheduled in cluster "test-cluster"
```

##### Claude's conclusion

Host is healthy (20% CPU, no swap, 78% VM memory assigned) — not a resource-contention issue.

###### Root cause

The volume-rollout failure for `upgrade-app` is caused by a stalled Longhorn engine, not the CSI/attach layer itself. Both Longhorn engine CRs (`pvc-1360e1e0...-e-0` and `pvc-2b84ab39...-e-0`) are sitting in state `stopped` with no `INSTANCEMANAGER` assigned despite healthy, provisioned `instance-manager` pods now running on all three nodes, and all six underlying replicas are likewise `stopped`. Because the engines never start, `attachdetach-controller` keeps retrying every ~40s with `AttachVolume.Attach failed ... rpc error: code = DeadlineExceeded`, the `cdi-upload-...-pvc-0` pod stays permanently `ContainerCreating` on edge-dev2, and `baseosmgr`/volumemgr surfaces the matching `appErr`: `RolloutDiskToPVC ... attempts to upload image failed`. The `pve-kratos` broker host is healthy (20% CPU, no swap, 78% VM memory assigned), ruling out resource contention.

This is the same "Longhorn engine never starts despite CSI attach retries" root cause already recorded for `TestThreeNodesUpgrade` in `live-investigation.md` for an earlier failure in this very run (app `c459cca0...`), and it matches the identical `FailedAttachVolume: ... DeadlineExceeded` signature the ledger shows as a known, recurring variant for this test (first logged against app `f34d0440...`, recurring again on 2026-12-05 against `c459cca0...`). Tonight's failure is a further recurrence of that same unfixed Longhorn engine-stall issue, not a new regression.

## [2026-12-05 -- 17.0.2-rc1 (run #103)](https://github.com/lf-edge/eve/actions/runs/47458363325)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/103/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.001513315s (excluding download) waiting for app "79e41354-9571-4b72-958c-7e221b285297" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: still no `"context"` import in any of those three files on `17.0-stable`, matching every prior occurrence in the ledger.

###### Root cause

The content tree `629965f3-833d-4316-9894-08773b17e062` (image `lfedge/evetest-ubuntu-ctr:1.0`) is wedged in `State:101` (`RESOLVING_TAG`) with empty `ContentSha256` and no `Error` field set, and `/run/downloader/ResolveStatus/` on the device has no entry for it at all (only a stale `restarted` marker) — meaning the resolver goroutine hung inside its first tag-resolve registry call and never even published a `ResolveStatus`. `zedbox` (pid 2858) is alive and not watchdog-tripped, confirming a hang rather than a crash, and `pkg/pillar/cmd/downloader/resolveimg.go`/`syncop.go`/`resolveconfig.go` on `17.0-stable` still have no `"context"` import, so the OCI tag-resolve path still has no deadline on the underlying registry HTTP call — identical to the root cause documented repeatedly in `live-ledger.md`. `evetest broker status` shows the host at only 3% CPU with some swap in use but no sign of VM-level starvation, so this isn't an infra/contention issue. This is a well-known, long-recurring issue: the identical signature (RESOLVING_TAG, 5-minute timeout, empty ResolveStatus, missing-`context` resolver) is logged in the ledger going back to 2026-11-15 (run #19) and recurring on at least five subsequent nights (2026-11-17, 2026-11-23 twice, 2026-11-26/27), so tonight's failure is at least the 7th occurrence of this same unfixed bug, not a new issue.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host is healthy (11% CPU, no swap, moderate memory headroom), ruling out infra contention as a cause.

**Root cause:** This is the same known `zedkube`/`zedmanager` failover-detection deadlock recorded repeatedly in `live-ledger.md` for `TestVMAppPurgeDuringFailover`, first identified 2026-11-19 and recurring on nearly every nightly run since (including 2026-12-01, 2026-12-03, and 2026-12-04). Live logs confirm the exact signature on both surviving nodes: `edge-dev1` is `EVE_DEVICE_STATE_SUSPECT` (deliberately powered off by the test to trigger failover, confirmed `status 3`/NotReady in `getKubeNodeInfo`), while `zedkube.checkAppsStatus` on both `edge-dev2` and `edge-dev3` permanently reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` for the test app (`8e51d0e3-fbad-4764-a162-3172b3e7f11e`, `failover-purge-app`), and `zedmanager.publishAppInstanceStatus` logs it as permanently "suppressed" — so no new-generation domain config is ever produced and no VMIRS/VMI is ever created (`kubectl get vmirs/vmi` on `edge-dev2` returns "No resources found"), exactly matching the test's "found []" assertion. This matches the root cause already analyzed for this exact failure signature on 2026-11-18 and every subsequent recurrence; it is an unfixed, long-standing deadlock, not a new regression, and is unrelated to this run's other failures.
#### TestClusterPVCRedownload

##### Failure

```
Device "edge-dev3": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

###### Root cause

Live evidence on `edge-dev3` shows the extra, unplanned reboot (the "observed 2" in "expected 1 reboot(s) but observed 2") was **not** the IOMMU/virtio-net kernel-softlockup panic seen in prior nights for this same test/signature — there is no `/persist/kcrashes` dmesg file on the device this time. Instead, the serial console shows the device's very first boot (started 2026-12-05T03:07:23Z) fell into the "chronic early-boot `mdev`/udev-coldplug OOM-killer storm" already documented in `live-ledger.md` (first noted 2026-12-03, run #93, as something "this image always produces during udev/mdev coldplug" but normally self-resolving) — except tonight it never resolved: hundreds of repeated `mdev invoked oom-killer` / `Out of memory: Killed process … (mdev)` cycles ran continuously from kernel uptime ~100s onward (matching a ~12-minute gap in newlog uploads, 03:17:00→03:29:40), until the device crashed and rebooted at 03:29:02 (`lastRebootReason: "Unknown reboot reason - power failure or crash"`, persisted `restartcounter` now at 3), exactly producing the harness's unplanned reboot before the test's own deliberate power-cycle later raised the count to the expected baseline. The broker host is currently healthy (17% CPU, no swap, ample memory), so this isn't infra overcommit at least right now. This is a known, recurring OOM pattern in origin (documented since 2026-12-03 as usually-benign background noise during boot), but this is the first time it has been observed to actually become fatal on a *normal* (non-crash-kernel) boot rather than just as a secondary nuisance inside a resource-starved kdump crash kernel — so while the symptom (TestClusterPVCRedownload reboot-count mismatch) is a recurring nightly theme, tonight's specific trigger (plain first-boot OOM exhaustion, no kernel panic) differs from the IOMMU/virtio-net softlockup panic that caused this same test/message on 2026-12-04 (`edge-dev1`). This does not share a root cause with this run's other already-investigated failure (`TestVMAppPurgeDuringFailover`'s zedkube/zedmanager deadlock), which is unrelated.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000975614s (excluding download) waiting for app "c898b0e8-c7a7-40be-9e82-757a18f7bf67" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`app-1`'s content tree (`e4e3ed72-88ba-43bf-a324-2f91f7546fed`, image `lfedge/evetest-ubuntu-ctr:1.2`) is permanently stuck at `State:101` (RESOLVING_TAG) with empty `ContentSha256`. Live device logs show `volumemgr`'s `MaybeAddResolveConfig(e4e3ed72...)` firing and logging "Done" at 01:46:26, and a corresponding `deleteResolveConfig for ee2650f8-...+lfedge/evetest-ubuntu-ctr:1.2+0` entry — confirming the pubsub key is built as `DatastoreID+RelativeURL+Counter`, embedding the raw tag reference (`lfedge/evetest-ubuntu-ctr:1.2`, which contains a `/`). `/run/volumemgr/ResolveConfig/` on the device is completely empty and `/run/downloader/ResolveStatus/` holds only a stale `restarted` marker — the resolve request never reaches the downloader, consistent with `socketdriver.Publish()` silently rejecting any key containing a slash while `publishResolveConfig()` discards the returned error. `zedbox` (pid 2879) is alive and not watchdog-tripped, and the sibling `app-2` (using a digest-pinned reference with no slash issue in that position) resolved and fully downloaded (`State:108`, 100%), isolating the hang to the tag-reference path.

This is a known, long-recurring issue per `live-ledger.md`, first attributed to this missing-timeout/silently-dropped-resolve mechanism on 2026-11-15 (run #19), recurring repeatedly since (2026-11-17, 2026-11-23, 2026-11-26/27, 2026-11-28, 2026-12-01), and specifically for this same test (`TestSwitchNIDeletedWithAppsAttached`) at least twice before (2026-11-17 and 2026-11-23). Tonight's failure is simply another instance of this same unfixed bug, not a new regression.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for device "edge-dev1" to upgrade to 17.0.2-rc1-k-amd64
```

##### Claude's conclusion

###### Root cause

`edge-dev1`'s node drain for the baseos upgrade is permanently stuck, not timing out due to resources. Live evidence: `baseosmgr`'s `BaseOsStatus` for `17.0.2-rc1-k-amd64` has been parked in `LOADING` (state 107) since 02:32:19, deferred via `shouldDeferForNodeDrain`/`nodedrain-step:request requester:eve-os-update`. `zedkube`'s drain loop has, ever since, been retrying every 5s (still ongoing as of 02:54, 20+ minutes) with the identical error: `evicting pod longhorn-system/instance-manager-1bd9b2528895d5758d8d542f68fae9c2 ... Cannot evict pod as it would violate the pod's disruption budget`. `kubectl get pdb -A` confirms that instance-manager's PDB has `MIN AVAILABLE 1` / `ALLOWED DISRUPTIONS 0`, and `kubectl get pods -o wide` shows the test's own workload (`virt-launcher-upgrade-app-edbee-0sbrd8-76n2m`) is still `Running` on `edge-dev1` — unlike prior successful drains in this ledger (e.g. the 2026-11-xx entries where the VMIRS evicted the app and rescheduled it to another node), here the app/volume was never relocated off edge-dev1, so its Longhorn instance-manager can never be safely evicted and the drain (and thus the whole upgrade) wedges forever. The broker shows the host at only 12% CPU with no swap, ruling out resource contention.

This does not match any prior `TestThreeNodesUpgrade` ledger entry — the known recurring causes are the k3s single-node-bootstrap race and the Proxmox `qmcreate` ZFS-lock timeout, plus two prior Longhorn-engine-stall variants (stuck `Engine` CR / longhorn-manager resource-version conflict), none of which involve an instance-manager PDB permanently blocking node-drain eviction while the app itself is still pinned to the draining node. This looks like a new, not-previously-tracked failure signature for this test/suite.

## [2026-12-04 -- 17.0.2-rc1 (run #98)](https://github.com/lf-edge/eve/actions/runs/47239944994)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/98/)

### TestDeviceConnectivitySuite: failure analysis

#### TestLACPBond

##### Failure

```

Timed out after 600.000s.
Expected to satisfy: LACP bond has IP, no errors and reports LACP status
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7796 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"NO0AWIBC" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53" DNSservers:"10.16.17.25:53"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/" total:3898} storageList:{device:"nbd11"} storageList:{device:"nbd2"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{mountPath:"/hostfs" total:281} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd12"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd4"} storageList:{device:"nbd8"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd13"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd10"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"nbd0"} storageList:{device:"nbd1"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd3"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/checkpoint"} bootTime:{seconds:1796352759} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"17.0.2-rc1-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"5ccdc5b7-9d12-4201-9d1f-c55ee4b36cf9" lastRebootReason:"NORMAL: First boot of device - at 2026-12-04T02:53:13.428722757Z" lastRebootTime:{seconds:1796352793 nanos:428722757} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796352870 nanos:368607091} lastSucceeded:{seconds:1796353185 nanos:437444910} ports:{ifname:"eth0" name:"ethernet0" free:true proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{timestamp:{seconds:1796353185 nanos:437151303}} usage:PhyIoUsageMgmtAndApps networkUUID:"00000000-0000-0000-0000-000000000000" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1796352870 nanos:368607091}} pnac_status:{}} ports:{ifname:"eth1" name:"ethernet1" free:true proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{timestamp:{seconds:1796353185 nanos:437156277}} usage:PhyIoUsageMgmtAndApps networkUUID:"00000000-0000-0000-0000-000000000000" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1796352870 nanos:368607091}} pnac_status:{}} ports:{ifname:"bond1" name:"lacp-bond" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" IPAddrs:"fe80::fcf0:3baf:cc0c:287a" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"interface bond1: no suitable IP address available" timestamp:{seconds:1796352885 nanos:56460276} severity:SEVERITY_ERROR} networkUUID:"52d97476-c876-4d50-b4e0-47452dcbec40" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1796352870 nanos:368607091}} pnac_status:{} bond_status:{mode:BOND_MODE_802_3AD mii_monitor:{enabled:true polling_interval:100} arp_monitor:{} lacp:{lacp_rate:LACP_RATE_FAST active_aggregator_id:1 partner_mac:"ca:fe:fe:80:68:22" actor_key:9 partner_key:9} members:{logicallabel:"ethernet0" mii_up:true lacp:{aggregator_id:1 actor_churn_state:BOND_LACP_CHURN_STATE_NONE partner_churn_state:BOND_LACP_CHURN_STATE_NONE}} members:{logicallabel:"ethernet1" mii_up:true lacp:{aggregator_id:1 actor_churn_state:BOND_LACP_CHURN_STATE_NONE partner_churn_state:BOND_LACP_CHURN_STATE_NONE}}}} ports:{ifname:"eth2" name:"ethernet2" isMgmt:true free:true dhcpType:4 subnet:"172.20.21.0/24" domainname:"test." proxy:{} macAddr:"ce:30:0f:9c:43:d9" IPAddrs:"172.20.21.146" IPAddrs:"fe80::60eb:c6b4:ac63:8f85" defaultRouters:"172.20.21.1" dns:{DNSservers:"10.16.17.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796353185 nanos:437133989}} usage:PhyIoUsageMgmtAndApps networkUUID:"97ab77ca-f585-4be8-836d-3797425a8e0c" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1796352870 nanos:368607091}} pnac_status:{}}}} HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796352865 nanos:595965004} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\xbb\xd6}\xa4\xb3Y\xea\x18\xf3Ϭ\x7f#\xcf-\xc1\xe5\xcd\x15\xef\x0ch\xa88\xc2@9\xcbl\x96\x9c\x82"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1796352875 nanos:322575282} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

The LACP bond (`bond1`/`lacp-bond`) actually worked the whole time — the device's own logs show DHCP completed and the IPv4 route for `172.20.20.123` was installed within ~15s of config application (`02:54:45`), and LACP itself was healthy throughout (`actor/partner churn state: none`, aggregator stable, port state 63 on both members — confirmed live via `cat /proc/net/bonding/*` right now). The problem is in `nim`'s DPC verification bookkeeping: the bond's very first test cycle at `02:54:45` recorded a transient `"interface bond1: no suitable IP address available"` failure (likely just a race at the instant of that first check), and because `dpcmanager.DpcManager.DpcMinTimeSinceFailure` is hardcoded to 5 minutes (`pkg/pillar/dpcmanager/dpcmanager.go:289`, gating `getNextTestableDPCIndex`/`IsDPCTestable`), the stale error wasn't allowed to be re-tested until `02:59:45` — and that retest apparently failed again, so it wasn't cleared until the *next* 5-minute slot at `03:04:45` (confirmed in `/run/nim/DeviceNetworkStatus/global.json` and the `DeviceNetworkStatus port modify` log lines: `LastFailed 02:54:45` → `LastSucceeded 03:04:45`). That's 10m15s after config submission (`02:54:30`), just 15s past the test's fixed 600s window, so `evetest` had already declared the timeout by the time the error field cleared.

The broker host is healthy (15% CPU, no swap, 80% memory assigned — not overcommitted), ruling out infra contention.

This is not an exact repeat of any prior `TestLACPBond` failure (none appears in `live-ledger.md`), but it is the same *class* of bug documented repeatedly elsewhere in the ledger: a fixed periodic retry/test interval in pillar (here `DpcMinTimeSinceFailure`, elsewhere `NetworkTestInterval` for `TestDeviceIPv6Connectivity` on 2026-11-20, or `waitForAppsToStartTimeout`/`SCEPRetryInterval` in other entries) landing right at or just past a test's fixed timeout budget, so the real state resolves moments after `evetest` gives up. Treat this as a known recurring *pattern* (first clearly logged 2026-11-20 for `TestDeviceIPv6Connectivity`), not a brand-new regression in EVE networking, though this exact test/interval pairing (`TestLACPBond` vs. `DpcMinTimeSinceFailure`) hasn't been logged before.

### TestKubeRegistrationSuite: failure analysis

#### TestKubeRegistrationClusterSetup

##### Failure

```
Device "edge-dev1": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

###### Root cause

Live diagnostics confirm this was a hard, unexplained reset of `edge-dev1`, not a graceful reboot: `console-output` shows normal kernel operation up to uptime ~137s, then the serial log simply goes dark and immediately re-enters UEFI POST/GRUB with no panic, oops, sysrq, or shutdown text anywhere in between (confirmed by grepping for `panic|sysrq|Restarting|reboot:` — zero hits). On the new boot, `nodeagent` explicitly logs `Default RebootReason: Unknown reboot reason - power failure or crash` because `/persist/boot-reason` was never written — i.e. EVE's own agentlog/watchdog machinery never got a chance to record a cause, which is the signature of the hardware watchdog (`/dev/watchdog`, visibly active and kicking all ~34 agent touch-files at `01:21:18` in the salvaged logs) firing rather than a kernel panic. The gap lines up exactly with harness timestamps: `edge-dev1` went `ONLINE → SUSPECT` at `01:27:13` while cluster nodes were still bootstrapping k3s, then `SUSPECT → BOOTING` at `01:33:47` (boot time `01:33:06`), right in the middle of the 11-minute "waiting for cluster nodes to become ready" loop. `evetest broker status` shows the host (`pve-kratos`) at only 34% CPU with zero swap used, ruling out host-side overcommit as the trigger, and device-side memory (46% of EVE's own partition) wasn't exhausted just before the gap either — so the stall responsible for the missed watchdog kick isn't yet pinpointed to a specific agent (no stale-touch-file warning survived in the recovered log segment, and `/persist/newlog/panicStacks` is empty).

This exact failure signature (`TestKubeRegistrationClusterSetup`, unexpected reboot classified as "power failure or crash") does not appear anywhere in `live-ledger.md`, so this is a new/previously unrecorded issue for this suite, not a known recurring one. It also doesn't share a root cause with anything else investigated in this run (no PR diff was provided, so no relatedness verdict applies).

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms the exact same signature live, matching the ledger exactly. No PR diff was provided for this investigation, so I'll skip the RELATED line.

**Root cause:** This is the same long-standing `zedkube`/`zedmanager` failover-detection deadlock documented extensively in `live-ledger.md` for `TestVMAppPurgeDuringFailover` (first identified 2026-11-19, and recurring on nearly every nightly run since, including last night 2026-12-03 and 2026-12-01). Live evidence from `edge-dev3` (still running, zedbox pid 3009, not watchdog-tripped) shows the exact known loop: `zedkube.checkAppsStatus` reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` logs `onTheDevice false, statusRunning false`, and `publishAppInstanceStatus` is permanently "suppressed" for the app UUID — meaning no new-generation domain config is ever handed to `domainmgr`, so no VMIRS is ever created, exactly matching the test's "found []" assertion. `edge-dev1` is `EVE_DEVICE_STATE_SUSPECT` (deliberately powered off by the test to trigger failover) while `edge-dev2`/`edge-dev3` are `ONLINE`, consistent with the expected failover scenario. `evetest broker status` shows the host healthy (19% CPU, no swap in use), ruling out infra/resource contention. This failure does not appear related to the other tests that already completed in this run (`TestDNIDandBackupDNID`, `TestVMIRSStrandedReplicasRecovery`) — it is purely a continuation of this known, unfixed deadlock bug.
#### TestClusterPVCRedownload

##### Failure

```
Device "edge-dev1": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

This is an exact match — same stack trace (`cache_tag_flush_range` → `intel_iommu_tlb_sync` → `__iommu_dma_unmap` → `virtnet_poll` → `switchdev_deferred_process_work`) as the softlockup/kernel panic documented in `live-ledger.md` for the 2026-12-03 run's `TestVMIRSStrandedReplicasRecovery` failure on `edge-dev`.

**Root cause:** `edge-dev1` hit a genuine kernel-level softlockup/panic at uptime 468s (≈2026-12-04T02:39:02-41Z, ~9 min into the test, well before the test's own deliberate power-cycle at 02:59:04): CPU#3 spun for 21s inside `switchdev_deferred_process_work` doing an IOMMU TLB flush under virtio-net RX processing, triggering `Kernel panic - not syncing: softlockup: hung tasks` and an automatic reboot via kdump. Because the test's reboot-count check baselines against only the deliberate power-cycle it issues later in the test, this unplanned crash-reboot pushed `edge-dev1`'s total observed reboot count to 2 against an expected 1, which is exactly what `devstate.go:398` flagged. `evetest broker status`-type resource pressure doesn't look implicated here — the device recovered and the test otherwise completed successfully (app reached RUNNING, no-redownload checkpoint passed), so this reads as an infrastructure/kernel-reliability fault rather than a `TestClusterPVCRedownload`-specific logic bug. This failure is unrelated to the other failure already investigated in this run (`TestVMAppPurgeDuringFailover`'s `zedkube`/`zedmanager` failover-detection deadlock) — different device, different subsystem, different symptom. It does, however, share the identical crash signature (same exact call stack) with the `TestVMIRSStrandedReplicasRecovery` failure from last night's run (2026-12-03, run #93), meaning this IOMMU/virtio-net softlockup panic is a recurring, not-yet-fixed kernel issue, first seen 2026-12-03, now reproduced a second time one night later against a different test/device.

### TestNodeClusterSuite: failure analysis

#### TestThreeNodesCluster

##### Failure

```
Device "edge-dev3": expected 0 reboot(s) but observed 1
```

##### Claude's conclusion

**Root cause:** `edge-dev3`'s unexpected reboot was caused by a genuine kernel panic, not a pillar/test issue. Its `/persist/kcrashes/dmesg-2026-12-04T01:39:31.log` shows a softlockup at kernel uptime ~348s: CPU#3 stuck for 22s inside a `switchdev_deferred_process_work` workqueue item performing an IOMMU TLB flush under virtio-net RX processing (`cache_tag_flush_range → intel_iommu_tlb_sync → __iommu_dma_unmap → virtnet_poll`), which escalated to `Kernel panic - not syncing: softlockup: hung tasks` and a kdump-triggered reboot (consistent with the observed 9-minute post-reboot uptime). The broker host itself looks healthy (30% CPU, no swap, moderate memory headroom), though the `clocksource: Long readout interval, skipping watchdog check` lines just before the panic hint at some vCPU scheduling delay possibly contributing.

This is the exact same signature (identical call stack, same IOMMU/virtio-net/switchdev mechanism) already recorded earlier tonight in this same run for `TestVMIRSStrandedReplicasRecovery` on a different device (`edge-dev`), so the two share a root cause — both point to a genuine, reproducible EVE kernel/IOMMU-driver bug rather than independent flakes. This exact signature does not appear anywhere in prior nights' entries in `live-ledger.md`, so it is a newly emerging issue (first seen tonight, 2026-12-04), not a previously known/recurring one. No PR diff was provided for this investigation, so no relatedness judgment to a specific code change is given.
#### TestClusterToSingleConversion

##### Failure

```
Device "edge-dev3": expected 1 reboot(s) but observed 2
```

##### Claude's conclusion

###### Root cause

`edge-dev3`'s kcrash directory (`/persist/kcrashes/dmesg-2026-12-04T03:04:27+00:00.log`) shows a genuine kernel panic: at kernel uptime 464s, CPU#3 soft-locked for 22s inside a `switchdev_deferred_process_work` workqueue item doing an IOMMU TLB flush during virtio-net RX (`cache_tag_flush_range → intel_iommu_tlb_sync → __iommu_dma_unmap → vring_unmap_one_split → virtnet_poll`), escalating to `Kernel panic - not syncing: softlockup: hung tasks` and a kdump-triggered reboot. This added an unplanned reboot on top of the deliberate reboot the test expects when converting the node to standalone (per `gotest.json`, the cluster-config-withdraw → standalone-conversion sequence completed normally around 03:13:29–03:13:57), yielding the observed "expected 1, observed 2" mismatch — the harness just counted the crash-induced reboot as the extra one. `evetest broker status` shows the host healthy (22% CPU, no swap), ruling out infra overcommit as a contributing factor.

This is the **exact same call stack** as the `TestThreeNodesCluster` failure already investigated earlier in this run (`live-investigation.md`), so the two share a root cause. It's also the identical signature first recorded last night in `live-ledger.md` for run #93 (2026-12-03, `TestVMIRSStrandedReplicasRecovery` on `edge-dev`), where it was noted as a brand-new signature. So this is not yet a long-established "known issue" in the ledger's history, but it has now recurred on two consecutive nightly runs and at least three times within tonight's run alone across different devices/tests — strongly indicating a real, increasingly reproducible EVE kernel/IOMMU-virtio-net driver bug rather than an isolated flake.

## [2026-12-03 -- 0.0.0-17.0-stable-de25ffaa (run #93)](https://github.com/lf-edge/eve/actions/runs/47007845388)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/93/)

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMIRSStrandedReplicasRecovery

##### Failure

```
timed out after 20m0.003670522s (excluding download) waiting for app "5be9c6ab-4215-45ae-ad69-42991bf4625e" (vmirs-chaos-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

###### Root cause

Live console output shows a genuine kernel-level crash on `edge-dev`: at kernel uptime 864s (≈01:22:53, ~13 min after the config was applied and the app had reached `INSTALLED`), CPU#2 soft-locked for 22s inside a `switchdev_deferred_process_work` workqueue item doing an IOMMU TLB flush under virtio-net RX processing (`cache_tag_flush_range` → `intel_iommu_tlb_sync` → `__iommu_dma_unmap` → `virtnet_poll`), which triggered `Kernel panic - not syncing: softlockup: hung tasks` and a kdump-triggered reboot into the crash kernel. The crash kernel then hit the same chronic early-boot OOM-killer storm this image always produces during udev/mdev coldplug (seen identically on the first boot too), but under the crash kernel's much smaller `crashkernel=128M` reservation this appears to be fatal — console output simply stops mid-OOM-storm, and the device has been completely silent (no IP, SSH unreachable, state `SUSPECT`) ever since. That's why `vmirs-chaos-app` is permanently stuck at `INSTALLED` and the test timed out after 20 minutes waiting for `RUNNING`. `evetest broker status` shows the host healthy (13% CPU, no swap), ruling out resource contention as a cause. This is a new failure signature — no occurrence of this test, `switchdev_deferred_process_work` softlockup, or this IOMMU/virtio-net panic appears anywhere in `live-ledger.md` — and it doesn't share a root cause with any other documented recurring issue; it looks like a genuine EVE/kernel networking-driver bug exposed by whatever network churn this VMIRS chaos test injects, compounded by the crash kernel's own resource-starved boot path failing to complete the vmcore capture and recover.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host is healthy (16% CPU, no swap, 76% VM memory assigned) — not an infra-driven flake.

**Root cause:** This is the same long-standing `zedkube`/`zedmanager` failover-detection deadlock extensively documented in `live-ledger.md` for `TestVMAppPurgeDuringFailover`, first seen 2026-11-15 (run #19) and recurring on nearly every nightly run since. After `edge-dev1` (the DNID node) was powered off and the app failed over, `kubectl get vmirs,vmi,pods -n eve-kube-app` on both surviving nodes (`edge-dev2`, `edge-dev3`) shows zero resources, and `edge-dev3`'s zedbox logs — still looping live, well past the 900s timeout — repeat the exact known signature: `zedkube.checkAppsStatus` reporting `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` logging `onTheDevice false`, `publishAppInstanceStatus` permanently "suppressed," and the kubevirt backend confirming `failover-purge-app-3921b-1 confirmed absent`. No new-generation domain config is ever handed to `domainmgr`, so no VMIRS is ever created. Broker host is healthy (16% CPU, no swap, 76% VM memory), ruling out an infra flake. This failure is unrelated to the other failure already investigated in this run (`TestVMIRSStrandedReplicasRecovery`, a kernel softlockup/panic on a different device) — it is purely a continuation of this known, unfixed `zedkube`/`zedmanager` deadlock bug.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00026142s (excluding download) waiting for app "8d1340a1-fb34-424a-ada5-1d835f5a36d2" (acl-app-2) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: `ResolveConfig.Key()` embeds `Name` (`lfedge/evetest-ubuntu-ctr:1.0`, which contains a `/`) directly into the pubsub key, and `socketdriver.Publish()` on this branch still rejects any key containing `/` — so the publish silently errors out, no file ever lands in `/run/volumemgr/ResolveConfig/`, and downloader never resolves the tag. This is the exact mechanism identified earlier in the ledger.

###### Root cause

`acl-app-2`'s content tree (`e8392446-249a-409a-a728-0b5adcbcc251`, image `lfedge/evetest-ubuntu-ctr:1.0`) is permanently wedged at `State:101` (RESOLVING_TAG) with an empty `ContentSha256`. Live logs show `volumemgr`'s `MaybeAddResolveConfig(e8392446...) Done` firing twice (01:15:56 and 01:21:16), yet `/run/volumemgr/ResolveConfig/` on the device is empty — the write never landed. The mechanism: `types.ResolveConfig.Key()` (`pkg/pillar/types/resolvertypes.go:26-28`) builds the pubsub key as `DatastoreID+Name+Counter`, embedding the raw image reference (`lfedge/evetest-ubuntu-ctr:1.0`, which contains a `/`); `socketdriver.Publish()` (`pkg/pillar/pubsub/socketdriver/publish.go:51-52`) explicitly rejects any key containing a slash, and `publishResolveConfig()` in `handleresolve.go` discards that returned error, so the resolve request is silently dropped. `zedbox` (pid 2915) is alive and not watchdog-tripped, consistent with a silently-dropped request rather than a crash/hang. This is the **same known, long-recurring issue** documented extensively in the ledger (first seen 2026-11-15, recurring on 2026-11-17, 2026-11-23 twice, 2026-11-26/27, 2026-11-28/run #68, and again 2026-12-01 against `acl-app-1`) — tonight's failure (against the sibling `acl-app-2`, same test suite) is simply another instance of this same unfixed bug, not a new regression. No PR diff was provided for this investigation, so no relatedness verdict applies.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for app "c459cca0-1348-4ee6-a706-158d82390a05" to be scheduled in cluster "test-cluster"
```

##### Claude's conclusion

This confirms it: replicas came up fine on all three nodes (two `running`, one `stopped` on edge-dev1), the volume got re-attach-requested repeatedly every ~90s since 02:10:58 (attach POST loop), but the engine (`pvc-43bd5a13...-e-0`) itself never transitioned out of `stopped` — it's never actually started despite the attach requests succeeding at the API level, so `attachdetach-controller` keeps retrying and the pod stays `ContainerCreating` forever.

I have enough evidence; summarizing.

**Root cause:** Longhorn's engine-controller reconciliation stalled. Live state shows a healthy 3-node k3s cluster (all nodes `Ready`, this run did *not* hit the usual "each node bootstraps its own single-node k3s" race) and the app's two Longhorn replicas came up `running` on edge-dev2/edge-dev3, but the corresponding engine CRs (`pvc-43bd5a13...-e-0`, `pvc-5e683fe8...-e-0`) have sat `stopped` with no assigned instance-manager since ~02:10, so `longhorn-manager` keeps re-issuing the same `attach` call every ~90s with no progress, and `attachdetach-controller`/CSI report `FailedAttachVolume: ... DeadlineExceeded`, leaving the CDI-upload pod stuck `ContainerCreating` — exactly why `evetest` timed out waiting for app `c459cca0…` to be scheduled. The host (`farfalle`/pve-kratos broker) is not overcommitted (16% CPU, no swap, 75% memory), ruling out resource contention as the cause.

This is the same known/recurring issue already in the ledger for this exact test: an identical "Longhorn engine never starts despite healthy replicas" mechanism was first recorded for `TestThreeNodesUpgrade` on an earlier night (app `f34d0440…`, same `FailedAttachVolume: ... DeadlineExceeded` signature, ledger line ~541), where it was noted as distinct from the test's other two known failure modes (k3s single-node-bootstrap race, and Proxmox ZFS-lock contention). Tonight's run is a further recurrence of that specific Longhorn-engine-stall variant, not a new regression and not related to the k3s-bootstrap-race variant that dominates most other ledger entries for this test.

## [2026-12-01 -- 0.0.0-17.0-stable-9e0f84ca (run #83)](https://github.com/lf-edge/eve/actions/runs/46549777270)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/83/)

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"36aba7a0-6729-4e8e-bb58-ffe62468a7ac"  appVersion:"1"  AppName:"bad-image-app"  state:INSTALLED  volumeRefs:"351de690-619a-4ebd-b3e0-343ea0711a31"
```

##### Claude's conclusion

This is a single-test run (not a multi-test suite batch), so there's no sibling failure in this run to correlate with.

###### Root cause

The purge logic itself worked correctly — this is not a recurrence of the zedmanager bug the test guards against. Live device state shows the content tree resolved/pulled by 01:29:08, the volume finished creating (`CREATED_VOLUME`) at 01:29:47, and the app actually reached `RUNNING` (`BootTime: 2026-12-01T01:31:45`), all stemming from `PurgeStartedAt: 2026-12-01T01:26:40`. That's a total of **5 min 5 sec** from purge to RUNNING — the app finished booting only ~5 seconds after the test's fixed 300s timeout expired, so `evetest` had already declared failure and frozen its last-seen status (`state:INSTALLED`) moments before the app actually came up.

`evetest broker status` shows the `farfalle` Proxmox host at the time of this run heavily overcommitted: 15/18 VMs running, 80.0 GiB assigned to running VMs (127% of the host's 62.8 GiB RAM), with 1.9 GiB of swap in use — consistent with the host-side resource contention that plausibly slowed the OCI image pull and/or VM boot just enough to blow the fixed 5-minute budget by a hair.

This specific failure signature ("Timed out after 300.000s... app reaches RUNNING after purge") does not appear anywhere in the ledger — it's a new manifestation, not a previously-logged recurrence. However, it fits the same broader chronic theme already extensively documented in the ledger since 2026-11-17: repeated `farfalle` host capacity/contention issues (ZFS storage-lock timeouts on 2026-11-17, -20, -22, and multiple times earlier in this same `TestAppsSuite` run's history) causing EVE/evetest operations to run slower than their fixed timeouts allow. Given the near-miss timing (5s over budget) and the overcommitted host at the moment of failure, the most likely cause is host-side resource contention slowing this test's image pull/boot path, rather than an EVE/pillar regression — though a 5-second margin is tight enough that a mild test-timeout tightness could also be a contributing factor.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

**Root cause:** This is the same recurring `zedkube`/`zedmanager` failover-detection deadlock documented extensively in the ledger for this exact test. Live inspection confirms it: `edge-dev1` is `EVE_DEVICE_STATE_SUSPECT` (powered off by the test to force failover), `kubectl get vmirs,vmi,pods -n eve-kube-app` returns zero resources on both `edge-dev2` and `edge-dev3`, and `edge-dev3`'s zedbox logs are still looping right now (well past the 900s timeout) with the signature `zedkube.checkAppsStatus: IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` / `zedmanager.getKubeAppActivateStatus: ... onTheDevice false, statusRunning false` / `publishAppInstanceStatus(...) suppressed` alongside the kubevirt backend repeatedly logging `failover-purge-app-1a51a-1 confirmed absent`. So the purge issued after `edge-dev1`'s failover never gets recognized as scheduled on the surviving node, no new-generation domain config is ever handed to `domainmgr`, and no VMIRS of any generation is ever created — exactly matching the test's assertion failure.

Per `live-ledger.md`, this exact "zero VMIRS found" variant of this bug was first identified 2026-11-19 (run #26), with a related "stale generation-0 survives" variant dating back to 2026-11-15 (run #19), and it has recurred on nearly every nightly run since (11-17, 11-18, 11-20 through 11-30) — tonight is simply the latest occurrence of this long-standing, unfixed issue, not a new regression. `evetest broker status` shows the host at only 10% CPU with no swap, ruling out an infra/resource-driven flake. It does not share a root cause with the other failing suites in this run (`TestDNIDandBackupDNID`, `TestVMIRSStrandedReplicasRecovery`).

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 300.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory 
ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 
ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpm0: No such file or directory 
ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 
WARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused 
ERROR:tcti:src/tss2-tcti/tcti-swtpm.c:613:Tss2_Tcti_Swtpm_Init() Cannot connect to swtpm TPM socket 
ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-swtpm.so.0 
WARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused 
ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-mssim.so.0 
ERROR:tcti:src/tss2-tcti/tctildr-dl.c:269:tctildr_get_default() No standard TCTI could be loaded 
ERROR:tcti:src/tss2-tcti/tctildr.c:430:Tss2_TctiLdr_Initialize_Ex() Failed to instantiate TCTI 
ERROR: Could not load tcti, got: "(null)"

Unexpected error:
    <*fmt.wrapError | 0x375e23b5a2c0>: 
    failed to execute script over SSH for app 67242de7-c97d-4a25-88f6-fe13e0add869: Process exited with status 1 (stderr: ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory 
    ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 
    ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpm0: No such file or directory 
    ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 
    WARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused 
    ERROR:tcti:src/tss2-tcti/tcti-swtpm.c:613:Tss2_Tcti_Swtpm_Init() Cannot connect to swtpm TPM socket 
    ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-swtpm.so.0 
    WARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused 
    ERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-mssim.so.0 
    ERROR:tcti:src/tss2-tcti/tctildr-dl.c:269:tctildr_get_default() No standard TCTI could be loaded 
    ERROR:tcti:src/tss2-tcti/tctildr.c:430:Tss2_TctiLdr_Initialize_Ex() Failed to instantiate TCTI 
    ERROR: Could not load tcti, got: "(null)"
    )
    {
        msg: "failed to execute script over SSH for app 67242de7-c97d-4a25-88f6-fe13e0add869: Process exited with status 1 (stderr: ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 \nERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpm0: No such file or directory \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 \nWARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused \nERROR:tcti:src/tss2-tcti/tcti-swtpm.c:613:Tss2_Tcti_Swtpm_Init() Cannot connect to swtpm TPM socket \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-swtpm.so.0 \nWARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-mssim.so.0 \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:269:tctildr_get_default() No standard TCTI could be loaded \nERROR:tcti:src/tss2-tcti/tctildr.c:430:Tss2_TctiLdr_Initialize_Ex() Failed to instantiate TCTI \nERROR: Could not load tcti, got: \"(null)\"\n)",
        err: <*ssh.ExitError | 0x375e23c15040>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live diagnostics show `domainmgr` logged `Failed to setup vTPM for 67242de7-...1.1: failed to launch vTPM instance: ... context deadline exceeded (Client.Timeout exceeded while awaiting headers)` at 02:32:21, right during the post-`SoftReboot` app activation (`BootTime` 02:32:28) — the RPC to the local vtpm-manager unix socket timed out, so `domainmgr` activated the domain without a TPM device (`DomainStatus` shows `VirtualTPM:false` despite `DisableVirtualTPM:false`). That's exactly why the guest has no `/dev/tpmrm0`/`/dev/tpm0` and `tpm2_nvread` fails — the swtpm process for this app (`67242de7-...`) is running on the host, but QEMU was never given the device at boot. `evetest broker status` currently shows the `farfalle` host at **111% of host memory assigned to running VMs with 1.9 GiB of swap in use** and a load average of ~14 on 40 CPUs, which is a plausible trigger for the vtpm-manager RPC stalling past its timeout under scheduling/swap pressure.

This is not the ledger's previously-documented recurring failure for this test (`zedmanager.checkLowPriorityApps`/`waitForAppsToStartTimeout` SSH-unreachable deadlock, seen 2026-11-18/20/23/24/25) — that one fails with "no reachable endpoint," whereas this one fails with a TCTI/TPM-device error after SSH succeeds. Instead, it matches the distinct vTPM-launch-timeout root cause recorded for `TestAppVTPMIsolation` on 2026-11-26, which was likewise attributed to `farfalle` memory overcommit (111% assigned, swap in use) — the same condition observed live right now. So this is a recurrence of that broader "vtpm-manager RPC timeout under host overcommit" pattern, just surfacing in a different test, rather than a new or previously-unseen bug.
#### TestAppVTPMCorruptStateRetention

##### Failure

```

Timed out after 300.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:94 with:
Unexpected error:
    <*fmt.wrapError | 0x375e26c22f80>: 
    failed to execute script over SSH for app d9b3a5ad-e2fd-432a-b7fb-a26e0efa1ceb: Process exited with status 1 (stderr: )
    {
        msg: "failed to execute script over SSH for app d9b3a5ad-e2fd-432a-b7fb-a26e0efa1ceb: Process exited with status 1 (stderr: )",
        err: <*ssh.ExitError | 0x375e24961500>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live diagnostics show `domainmgr` explicitly logged `Failed to setup vTPM for d9b3a5ad-...1.1: failed to launch vTPM instance: ... context deadline exceeded (Client.Timeout exceeded while awaiting headers)` at 03:01:39, right before this app's domain was created/activated at 03:02:48 — the RPC to the local vtpm-manager unix socket (`http://unix/launch?id=...`) timed out, so `domainmgr` activated the domain anyway with no TPM device. This is confirmed by the live `DomainStatus` (`DisableVirtualTPM:false` but `VirtualTPM:false`) and by `/run/domainmgr/xen/xen1.cfg`, which contains no `tpm-tis`/`tpmdev` device at all — exactly why `test -c /dev/tpmrm0 -o -c /dev/tpm0` inside the guest kept failing (exit status 1, empty stderr) for the full 5-minute `Eventually` window at vtpm_helpers_test.go:94.

`evetest broker status` shows the `farfalle` host currently at **102% of host memory assigned to running VMs with 1.9 GiB of swap in use** and load ~6-9 across 40 CPUs — a plausible trigger for the vtpm-manager RPC stalling under scheduling/swap pressure.

This shares the exact same root cause as this run's earlier `TestAppVTPMIsolation` investigation (recorded in `live-investigation.md`'s predecessor and the ledger), not a new/distinct bug. Per the ledger, this specific "vtpm-manager launch RPC timeout under host overcommit" signature (`failed to launch vTPM instance: ... context deadline exceeded`) has one prior recorded occurrence, on `TestAppVTPMIsolation` on 2026-11-26 — so this is a recurring, known environmental/product interaction, now confirmed for a second time on a different test (`TestAppVTPMCorruptStateRetention`), rather than a brand-new issue.
#### TestControllerSigningCertChange

##### Failure

```
timed out after 10m0.029320745s (excluding download) waiting for app "ff627af9-9c5a-48c3-97e9-de6a670b90e4" (signing-cert-app1) on device "edge-dev" to reach RUNNING state (last state: INITIAL)
```

##### Claude's conclusion

I have enough live evidence now to explain what's going on.

###### Root cause

The device rebooted as scheduled by the test's phase‑6 `SoftReboot`, but the reboot itself was already abnormal — the recorded reason is `fatal: agent zedbox[2887]: user containerd stopped: <nil>` rather than a clean shutdown, which left the TPM PCR state inconsistent: vaultmgr's post‑boot local unseal fails with `TPM_RC_POLICY_FAIL`/"no valid PCR index combination found" (mismatching PCR 14), so `vault` stays `locked, awaiting controller key`. Recovery then depends on remote attestation, but attestation itself fails every ~15s in an endless loop with `VerifyAuthContainerHeader: local server cert hash does not match in authen (32 bytes), senderStatus SenderStatusCertMiss`. The device logs show `parsePublishControllerCerts` repeatedly flip-flopping between the two cert SHAs produced by the test's two back-to-back `RotateControllerSigningCert()` calls instead of converging on the latest one — it never resolves which signing cert to trust, so the attestation AuthContainer never verifies, the vault never unseals, volumemgr stays blocked (`Waiting for VaultStatus initialized`), zedmanager's app install never proceeds past `doInstallVolumeRef`/INITIAL, and `signing-cert-app1` never reaches RUNNING — exactly matching the 10‑minute timeout and `last state: INITIAL`.

This looks like a genuine, reproducible bug in the controller-signing-cert / vault-unseal recovery path when two rapid cert rotations are followed immediately by a reboot — exactly the scenario this test is designed to exercise (its own doc comment anticipates "a stale cached serverSigningCertHash" showing up around a second rotation). It does not match the earlier vTPM-launch-timeout root cause already recorded in `live-investigation.md` for this run (that one is an RPC timeout under host memory overcommit; `evetest broker status` here shows a healthy, non-overcommitted host at 54% memory/load ~6-9). I found no prior occurrence of `TestControllerSigningCertChange`, `SenderStatusCertMiss`, or this cert-flip-flop/PCR14 pattern in `live-ledger.md`, so this appears to be a new, previously unrecorded failure rather than a known recurring issue.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for app "1fd3a3be-6333-4f08-8847-7d9ddfc7ec98" to be scheduled in cluster "test-cluster"
```

##### Claude's conclusion

**Root cause:** The cluster formed correctly this run (all three nodes joined, `nodes.longhorn.io` shows edge-dev1/2/3 all `Ready`/`Schedulable`), ruling out the test's usual k3s single-node-bootstrap race and the Proxmox `qmcreate` ZFS-lock timeout. The actual block is storage: app `upgrade-app`'s (`1fd3a3be-…`) CDI-upload pod has sat `ContainerCreating` on `edge-dev3` for ~10 minutes, with `kubectl describe pod` showing repeated `FailedAttachVolume`/`DeadlineExceeded` for its two Longhorn PVCs. Both `Engine` CRs (`pvc-25f184b0…-e-0`, `pvc-ca0fed5a…-e-0`) are stuck `state: stopped` with no node assigned, even though 2 of 3 replicas are healthy and `running` on edge-dev2/edge-dev3 (the edge-dev1 replica is `stopped`). The longhorn-manager log pinpoints why: since 02:24:58 it has been stuck in a perpetual once-per-minute retry loop — `failed to update instance map for instance manager instance-manager-1bd9b2528895d5758d8d542f68fae9c2: ... the object has been modified; please apply your changes and try again` — a resource-version conflict in the instance-manager controller on edge-dev1 that never resolves, so the engine process on that node's instance manager is never actually started and the attach/CDI-upload never completes.

This is the exact same signature (Longhorn `Engine` CR permanently stuck `stopped`/no-node, 2-of-3 replicas healthy, blocking `upgrade-app`'s CDI-upload attach) recorded once before in the ledger for this same test, first seen on 2026-11-28 (run #68), where it was flagged as a new, not-previously-tracked mechanism distinct from this test's other known failure modes. Tonight's run adds the missing piece — the longhorn-manager's unresolvable `instance-manager` resource-version conflict loop — so this looks like a recurrence of that 2026-11-28 issue rather than a brand-new one. Broker status shows the host at 105% memory overcommit but low CPU (13%) and minimal swap (0.8 GiB), similar to the 2026-11-28 occurrence's "not resource-starvation" conclusion, so this looks like a genuine Longhorn/k3s controller bug rather than host contention.

## [2026-11-30 -- 0.0.0-17.0-stable-dda4c4c7 (run #78)](https://github.com/lf-edge/eve/actions/runs/46332207829)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/78/)

### TestBootstrapSuite: failure analysis

#### TestBootstrapWithManualProxyConfig

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: failed waiting for VM 112 creation: timed out after 5m0s waiting for Proxmox task UPID:farfalle:0034DD4F:883261A8:6B0CD3A8:qmcreate:112:root@pam:
```

##### Claude's conclusion

**Root cause:** The EVE device VM (111) provisioned normally in ~41s, but the subsequent SDN device's `qmcreate:112` Proxmox task never completed — evetest's broker log shows it submitted the task at 01:38:46 and then waited the full 5-minute client-side timeout before giving up and force-removing VM 112 at 01:43:58 (`"Removed VM 112 of failed setup"` → `timed out after 5m0s waiting for Proxmox task`). This happened entirely at VM-provisioning time before any EVE/pillar code ran — `evetest eve info`/`sdn status` confirm no device or SDN state exists now (teardown already completed).

`evetest broker status` shows the `farfalle` Proxmox host currently at 108% memory overcommit (68.0 GiB assigned to running VMs vs 62.8 GiB total), with 3.6 GiB of swap in use and a 15-minute load average of 14.87 on 40 CPUs — consistent with the host being under enough contention to stall a `qmcreate` task rather than fail it outright.

Per the ledger, `farfalle` has a long, well-documented history of `qmcreate`/storage-provisioning contention going back to 2026-11-17, recurring repeatedly through 2026-11-29 (usually surfacing as Proxmox explicitly reporting `can't lock file '.../pve-storage-farfalle-pve-zfs-pool' - got timeout`, sometimes as `no worker upid - start worker failed`). Tonight's exact symptom — the task never returning at all, so evetest's own 5-minute client wait trips instead of Proxmox reporting an error — does not appear verbatim in the ledger, so it's a new specific manifestation, but it fits the same long-running class of `farfalle` host infrastructure contention rather than an EVE/pillar code defect.

No PR diff was supplied for this investigation.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"7YBWS772"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd4"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd5"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd9"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd1"}  storageList:{device:"nbd11"}  storageList:{device:"nbd7"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd13"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd14"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/vault/volumes"}  bootTime:{seconds:1796004727}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-dda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"fdbcd957-c2ce-47eb-ba39-555466ceecbf"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dda4c4c7-kvm-amd64 at 2026-11-30T02:11:25.405865758Z\n"  lastRebootTime:{seconds:1796004685  nanos:406660363}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1796004863  nanos:104261369}  lastFailed:{seconds:1796004878  nanos:706618588}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1796004878  nanos:706457787}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"9f555dc8-2639-4915-898e-4b04fa432528"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796004863  nanos:104261369}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1796004655  nanos:222627189}  lastFailed:{seconds:1796004893  nanos:768607597}  lastSucceeded:{seconds:1796004782  nanos:476587497}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1796004896  nanos:89953713}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"9f555dc8-2639-4915-898e-4b04fa432528"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796004655  nanos:222627189}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1796004896  nanos:89953226}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1796004760  nanos:736630354}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xc3\xc4\xc6\xe5\x0e\xf7R>&\xf1ݯ\xcb\xcb\xd3\x01H\xf7)\xb7\x9cd\t\xe7\x0e\xa5\x8a\xb8\xe9\xa1*a"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

**Root cause:** Live evidence matches the well-documented PNAC-disable/DPC-fallback oscillation exactly. `DevicePortConfigList/global.json` shows `CurrentIndex:1` stuck on the stale DPC (`TimePriority 02:10:55`, `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed in step 1 of the test. The newer cycle-1 DPC (`TimePriority 02:14:23`, `PNAC.Enabled:false` — the disable/pre-auth-VLAN step) has `LastSucceeded: 0001-01-01` and perpetually fails with "context deadline exceeded" trying to reach `adam.evetest` from the pre-auth VLAN IP `172.20.20.123`, so `dpcmanager` never promotes it. Live `ip -4 addr show eth0` confirms the interface is still at `172.20.10.123/24`, the authenticated VLAN — it never moved to pre-auth — so the test's 3-way `Eventually` (cert removed + PNAC disabled + pre-auth VLAN, all simultaneously) can never be satisfied, timing out at 300s.

This is a long-standing, known/recurring issue per `live-ledger.md`, first identified 2026-11-17 and recurring in essentially every nightly run since (through at least 2026-11-29), affecting both `TestPNACWithoutProxy` and `TestPNACWithProxy`. Tonight's failure is a continuation of that same unresolved bug, not a new regression — no new root cause or environmental factor found. No PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"IIV05SJD"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd1"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{device:"nbd11"}  storageList:{device:"nbd8"}  storageList:{device:"nbd5"}  storageList:{device:"nbd10"}  storageList:{device:"nbd7"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd4"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  bootTime:{seconds:1796006990}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-dda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"a7dac16b-6a81-4ea5-a556-da6206ed3644"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dda4c4c7-kvm-amd64 at 2026-11-30T02:49:07.561589068Z\n"  lastRebootTime:{seconds:1796006947  nanos:561193854}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1796007074  nanos:694024872}  lastFailed:{seconds:1796007093  nanos:41255278}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1796007093  nanos:41134220}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"f5ab2d84-cbe0-4730-87a4-ca824eea502a"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796007074  nanos:694024872}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1796006917  nanos:578808082}  lastFailed:{seconds:1796007108  nanos:115221142}  lastSucceeded:{seconds:1796007044  nanos:503976531}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1796007110  nanos:500443588}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"f5ab2d84-cbe0-4730-87a4-ca824eea502a"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796006917  nanos:578808082}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1796007110  nanos:500443458}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1796007021  nanos:148588410}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xc3\xc4\xc6\xe5\x0e\xf7R>&\xf1ݯ\xcb\xcb\xd3\x01H\xf7)\xb7\x9cd\t\xe7\x0e\xa5\x8a\xb8\xe9\xa1*a"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Same exact pattern as the earlier `TestPNACWithoutProxy` failure. `CurrentIndex:1` is stuck on the stale DPC (`new-scep-profile`, `PNAC.Enabled:true`) which fails with "No certificate enrollment status found for SCEP profile", while the newer cycle-1 DPC (`PNAC.Enabled:false`, submitted at 02:51:14) never succeeds (`LastSucceeded: 0001-01-01`) because from the pre-auth IP `172.20.20.123` it can't reach `adam.evetest`, so `dpcmanager` never promotes it and `eth0` stays at `172.20.10.123/24` (the authenticated VLAN) instead of moving to the pre-auth VLAN.

**Root cause:** This is the identical DPC-fallback oscillation already diagnosed for `TestPNACWithoutProxy` earlier in this same run — the two tests share the same bug, just hit on the PNAC-disable/cert-removal cycle. The disable-PNAC DPC candidate can never validate connectivity from the pre-auth VLAN (it's isolated from the controller by design), so `dpcmanager` keeps falling back to the old enrolled-cert DPC, which itself now fails because the cert was already removed as part of the test — a catch-22 that prevents the device from ever satisfying "cert removed + PNAC disabled + pre-auth VLAN" simultaneously, timing out at 300s every time.

This is a known/recurring issue per `live-ledger.md`, appearing for both `TestPNACWithoutProxy` and `TestPNACWithProxy` in essentially every nightly run since it was first identified on 2026-11-17 (run #22), through last night (2026-11-29, run #73) and now tonight — not a new regression. No PR diff was supplied, so no RELATED verdict applies.
#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7796  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"PX48QYPA"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd11"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd12"}  storageList:{device:"nbd2"}  storageList:{device:"nbd3"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd8"}  storageList:{device:"nbd13"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd5"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd9"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd4"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/log"}  bootTime:{seconds:1796009305}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-dda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"bdfd3287-91f0-42a6-a596-f194ac8f957d"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-30T03:28:52.870409545Z"  lastRebootTime:{seconds:1796009332  nanos:870409545}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1796009419  nanos:621330495}  lastSucceeded:{seconds:1796009786  nanos:712985285}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1796009726  nanos:643178537}}  usage:PhyIoUsageMgmtOnly  networkUUID:"1dbb1ac1-def6-4746-b663-86703c140a45"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796009419  nanos:621330495}}  pnac_status:{}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1796009786  nanos:712746099}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"6aefbe5d-a321-4005-9c98-0fa971c3fba4"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796009419  nanos:621330495}}  pnac_status:{}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1796009786  nanos:706885699}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"89fec86f-6882-417f-b968-205e4df4f4bd"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796009419  nanos:621330495}}  pnac_status:{}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.6.25:53: skipped nameserver 10.35.6.25: DNS server is from a different network"  timestamp:{seconds:1796009786  nanos:706675899}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"c3b6b7c3-8582-4186-950b-589964f45562"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1796009419  nanos:621330495}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1796009403  nanos:474101954}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xc3\xc4\xc6\xe5\x0e\xf7R>&\xf1ݯ\xcb\xcb\xd3\x01H\xf7)\xb7\x9cd\t\xe7\x0e\xa5\x8a\xb8\xe9\xa1*a"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1796009404  nanos:719267435}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

Live `DeviceNetworkStatus` on the paused device confirms the exact same signature as last night's run: `eth2` has `DNSServers:["10.35.7.25"]` configured and `Up:true`, yet `LastSucceeded:"0001-01-01T00:00:00Z"` and `LastError:"...interface eth2: no DNS server available"` — i.e. the controller-connectivity test on `eth2` reports no DNS server available despite one clearly being configured and present in status, so `eth2` never achieves a healthy DPC test. This blocks the test's `Eventually` ("all four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy") from ever holding, since three of four ports must be healthy and eth2 instead perpetually fails. `eth3`'s error here (`server misbehaving` from `10.35.4.25`) is a DNS-resolution failure as the test expects for that port, so it's not the blocker.

This is **not** the same root cause as the `TestPNACWithoutProxy`/`TestPNACWithProxy` failures already investigated earlier in this run (those involve `dpcmanager` stuck between SCEP/pre-auth-VLAN DPC candidates) — this only shares the superficial "DNS/DPC" theme.

Per `live-ledger.md`, this is a **known, recurring issue**: `TestDNSFunctionality` failed with this identical pattern (`eth2` "no DNS server available" despite a configured DNS server) on the 2026-11-29 nightly run (#73), where it was first flagged as new/previously-unrecorded. Tonight's occurrence is a repeat of that same bug, now confirmed to be recurring rather than a one-off.

No PR diff was supplied for this investigation, so no RELATED verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms edge-dev1 is the device the test powered off as the failover trigger (no network reachability, consistent with it being deliberately knocked down), while edge-dev2/edge-dev3 are both healthy but stuck in the deadlock loop. I have enough evidence now.

###### Root cause

Live inspection on `edge-dev3` (and `edge-dev2`) shows `zedbox` logs looping indefinitely — right now, still past the 900s timeout — with the exact known deadlock signature: `zedmanager.getKubeAppActivateStatus` reporting `not designated, ... onTheDevice false, statusRunning false`, `publishAppInstanceStatus(...) suppressed: IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, and the kubevirt backend repeatedly confirming `failover-purge-app-3050d-1 confirmed absent`. `evetest eve kubectl get vmirs,vmi,pods -n eve-kube-app` returns zero resources on both surviving nodes (`edge-dev2`/`edge-dev3`), confirming no new-generation domain config was ever handed to `domainmgr`, so no VMIRS is ever created for the purge issued after `edge-dev1`'s failover. `edge-dev1` is unreachable (no IP detected), consistent with the test's deliberate power-off to force failover onto `edge-dev2`/`edge-dev3`. `evetest broker status` shows the host at only 8% CPU and no meaningful swap/overcommit, ruling out an infra/resource-driven flake. Per `live-ledger.md`, this exact "zero VMIRS found" variant of the `zedkube`/`zedmanager` failover-detection deadlock in `TestVMAppPurgeDuringFailover` was first identified around 2026-11-15/2026-11-19 and has recurred on nearly every nightly run since, so this is a continuation of a known, long-standing, unfixed bug rather than a new regression, and it does not appear related to the other failing suites in this run.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.00021664s (excluding download) waiting for app "22c199ad-ed6e-4811-958d-0a935d787031" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

This is the identical failure signature seen on this exact test before. `upgrade-test-app`'s volume (`48e17f9e-b9bb-4640-89a4-8249b0d73d53#0`) started its `CreateVolume` worker at 03:14:41, logged `UnpackClientImage: for image :...evetest-ubuntu-ctr@sha256:333e5cba...` — and that is the last log line ever produced for it, ~8 minutes before the test's 10-minute timeout fired. Live inspection confirms it's a genuine hang, not an error: `ctr -n eve-user-apps image ls` / `snapshot ls` both return completely empty (no snapshot, no partial image), yet containerd (PID 5469) is alive, and `/proc/5469/task/6301/stack` shows a worker thread blocked in `ext4_create → jbd2_journal_stop → jbd2_log_wait_commit` on `/persist` (vmstat confirms ~25-31% iowait on an otherwise idle device) — disk space itself is not the problem (58.4G free).

`evetest broker status` shows the `farfalle` host currently at **127% of host memory assigned to running VMs** with 2.6 GiB of swap in use across 13 concurrently running VMs, which is consistent with the kind of storage/host contention that produces slow ext4 journal commits on a guest's virtual disk.

Per the ledger, this is a **known, recurring issue** for this exact test (`TestEVEUpgradeKVMtoKVM`, "last state: CREATING_VOLUME", `UnpackClientImage`-then-silence, empty `ctr image/snapshot ls`): first seen 2026-11-23 (run #42), and recurring on 2026-11-24 (run #47) and 2026-11-25 (run #52) — tonight (2026-11-30) is a further occurrence of the same signature after a few clean nights in between, pointing to persistent, intermittent host storage contention rather than a pillar code defect.

No PR diff was supplied for this investigation, so no relatedness judgment is given.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.000839117s (excluding download) waiting for app "ce8908a7-971c-48d7-b753-f5f5c3ba470f" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: INITIAL)
```

##### Claude's conclusion

###### Root cause

`upgrade-test-app` never left `INITIAL` because volumemgr's startup `kubeapi.WaitForKubernetes(..., WaitForLonghorn: true)` gate (`pkg/pillar/cmd/volumemgr/volumemgr.go:401`, bounded by `clusterStorageWait = 30m`) has not yet opened. Device logs show volumemgr logged `volumemgr run: wait for kubernetes` at 03:54:14 and then **no further subscription/processing log of any kind since** (its only ongoing activity is the separate `volumeMgrStatusTask` goroutine printing periodic disk-usage lines) — so the volume for `b1b5e517-...` was never even requested from containerd/longhorn, consistent with `zedmanager` logging `countRunningAppsForUUIDs: ... INITIAL` on a ~5s loop for 20+ minutes straight. Live `kubectl get pods -A` confirms why the gate is stuck: `longhorn-system`'s entire CSI stack (`csi-attacher/provisioner/resizer/snapshotter/csi-plugin`) is `ContainerCreating` for 7m41s+, `cdi-deployment` and `virt-controller` are in `CreateContainerError` (crash-looping), and `virt-handler` is stuck `Init:0/1` — classic symptoms of an overloaded single-node k3s VM failing to converge its kubevirt+CDI+longhorn control plane within the test's 10-minute window (while volumemgr's own internal gate patiently waits up to 30 minutes). `evetest broker status` shows the `farfalle` host at 102% of host memory committed to 13 concurrently running VMs with 2.7 GiB swap in use and a load average of 12 — consistent with the kind of host contention that slows pod scheduling/image pulls enough to blow the 10-minute test budget.

This is the **same underlying class of failure already investigated earlier in this run** for `TestEVEUpgradeKVMtoKVM` (host storage/memory contention on `farfalle` manifesting as a containerd ext4-journal stall) — both trace back to the same overcommitted host, just surfacing through different subsystems (ext4 journal write stall there vs. the kubevirt/longhorn convergence gate here).

Per the ledger, this is also a **known, recurring issue for this exact test**: the identical "stuck `INITIAL`, volumemgr wedged on `WaitForKubernetes`/longhorn readiness, CSI pods `ContainerCreating`" signature was first recorded 2026-11-22 (run #37), and the same broader mechanism (overloaded single-node k3s VM, kubevirt/CDI/longhorn failing to converge in time) recurred again 2026-11-23 (run #42, via a Gomega-receive timeout) and in multiple other variants (post-upgrade `virt-api` webhook `HALTING` stalls on 2026-11-19, 2026-11-20, 2026-11-24, 2026-11-25, 2026-11-29). So tonight is a further occurrence of this long-standing, intermittent host-resource-contention problem for `TestEVEUpgradeKubevirtToKubevirt`, not a new bug.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev2")
```

##### Claude's conclusion

The `farfalle` host is again at 127% memory overcommit with swap active, consistent with the broader recurring contention pattern noted throughout the ledger, but this specific failure's mechanism is a deterministic race, not slowness.

###### Root cause

`TestThreeNodesUpgrade` failed because all three nodes (edge-dev1/2/3) independently bootstrapped their own single-node k3s clusters instead of joining a shared 3-node cluster. Live evidence: `kubectl get nodes` on each device shows only itself (`edge-dev1` sees only `edge-dev1 Ready control-plane`, etc.), and `/persist/kubelog/k3s-install.log` on all three shows `First time for k3s install` / `Single node mode prepare config.yaml for <node>` within 4 seconds of each other (04:35:20–04:35:24) — the classic signature of `cluster-init.sh`'s one-shot, no-retry first-boot check losing the race against zedkube applying `EdgeNodeClusterConfig` on each node. `evetest cluster info` corroborates this, with storage health flapping between `SERVICE_STATUS_FAILED`/`HEALTHY` as each node tries to stand up its own full kubevirt/longhorn stack alone.

This is not related to the earlier `TestEVEUpgradeKVMtoKVM`/`TestEVEUpgradeKubevirtToKubevirt` failures already investigated in this run — those were resource-contention stalls in different tests/mechanisms, while this is a deterministic bootstrap race specific to `TestThreeNodesUpgrade`. Per the ledger, this is a **well-established, long-standing recurring issue** for this exact test, first recorded 2026-11-19 (run #26) and recurring repeatedly since (e.g. 2026-11-20, 2026-11-26, and multiple other nights) — tonight is a further occurrence of the same `cluster-init.sh`/zedkube race, not a new regression.

## [2026-11-29 -- 0.0.0-17.0-stable-dda4c4c7 (run #73)](https://github.com/lf-edge/eve/actions/runs/46209074407)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/73/)

### TestBootstrapSuite: failure analysis

#### TestBootstrapWithTransparentProxy

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

**Root cause assessment:**

The device never onboarded because its EVE NIC never transmitted a single packet on the SDN-side link: dnsmasq for `network0` shows zero DHCPDISCOVER requests over the whole 10-minute onboarding wait, and a live tcpdump plus interface counters on the SDN's representor port (`eth0`, MAC `ca:fe:fe:80:68:22`) show only ~32 RX/21 TX packets total since boot (SDN's own control traffic) — none generated by the EVE guest. The EVE console log shows a completely normal single boot (no crash/reboot loop) that reached the login prompt and started all linuxkit shims including pillar, so the guest itself came up fine; the failure is that its network interface never produced any traffic (no DHCP, no ARP) on the virtual link to the SDN, which is why `evetest eve ssh`/`info` also fail with "no IP address detected" / "not onboarded". This looks like a link/NIC-attachment-level problem between the EVE Proxmox VM and the SDN rather than anything in pillar's proxy-handling logic itself, since the two other proxy variants in this very run (`TestBootstrapWithManualProxyConfig(UsingOverrideJSON)`) passed using the same harness and SDN image. Broker host load (9% CPU, 26.8 GiB free, no swapping actively) doesn't show obvious overcommit at the moment, though 86% of host memory is assigned to 11 concurrently running VMs, so transient contention during this device's boot/NIC-attach window can't be ruled out. This specific test/failure signature does not appear anywhere in the historical ledger, so it is not a known/recurring issue — this is the first occurrence. I can't pin down a definitive root cause beyond "EVE's interface never came up/sent traffic" from the artifacts available; deeper diagnosis would need Proxmox-side vNIC/vnet attach logs for VM 107, which aren't accessible from here.
#### TestBootstrapWithMgmtVLAN

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

###### Root cause assessment

This device's EVE guest booted cleanly to login (~03:04:12), but then sat silent on the console until **`Rebooting EVE. Reason: Watchdog report for IMGA ... at 2026-11-29T03:14:03Z: 250 /run/watcher.touch`** — i.e. EVE's own internal watchdog self-rebooted the device because `/run/watcher.touch` went stale for 250s, meaning some agent stopped being kicked mid-boot. That hang fully explains the onboarding timeout: dnsmasq's mgmt-vlan DHCP server log shows zero DHCPDISCOVER/lease activity the whole run, the SDN-side `eth0` port saw almost no traffic (38 RX/22 TX packets total over ~10 min), and Adam's logs contain no trace of this device's onboard cert/serial at all — the device never got far enough to bring up networking and talk to the controller. The device then did a clean containerd/shim shutdown and re-booted into GRUB/UEFI, confirming this was a real watchdog-triggered reboot, not an artifact of my read-only commands (I never touched the device before it rebooted).

A plausible contributing/triggering factor: `evetest broker status` shows the host is currently running 13 of 16 VMs with 64 GiB assigned against only 62.8 GiB available (102% overcommit) and 2 GiB of swap in use — the kind of host memory pressure that can stall a guest's vCPU threads long enough to miss watchdog kicks. I can't prove this caused the specific stall (no direct pillar/agent log is reachable since the device never got an IP), but it's consistent with the symptom.

This does **not** share the same root cause as the earlier `TestBootstrapWithTransparentProxy` failure investigated in this run: that device also never onboarded, but its console showed a perfectly normal boot with **no reboot/watchdog event at all** — just a NIC that never produced link traffic. Here, by contrast, there's a clear internal watchdog self-reboot partway through the wait. Both share the surface symptom ("onboard timeout, no DHCP traffic observed"), but the underlying mechanism looks different (dead/unconfigured NIC vs. an internal agent/boot hang severe enough to trip the watchdog).

Per the ledger, `TestBootstrapWithMgmtVLAN` has no prior entries — this is the first recorded occurrence of this specific test/failure, not a known recurring issue.
#### TestBootstrapWithMgmtVLANUsingOverrideJSON

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

Based on this investigation, I have enough to answer.

###### Root cause assessment

This failure shares the **same root cause as the `TestBootstrapWithMgmtVLAN` failure already investigated earlier in this run**: the EVE console log shows an identical watchdog self-reboot — `Rebooting EVE. Reason: Watchdog report for IMGA ... at 2026-11-29T03:14:03Z: 250 /run/watcher.touch` — followed by two further boot cycles (login reached at 03:17:50 and again at 03:22:12) with no further console activity afterward and no DHCP/network traffic ever produced (SDN's `eth0` shows only ~22/29 packets total, all its own control traffic; the device has no IP and `eve ssh`/`sdn ssh` both fail with "no IP address"). This is consistent with pillar/agent startup stalling early in each boot before networking comes up, severe enough to miss watchdog kicks.

This device ran on client session `037275fa`, the very same session that ran `TestBootstrapWithMgmtVLAN` right before it in this same suite — so it's effectively a repeat of the identical failure mode on the same broker/host context. `evetest broker status` currently shows the `farfalle` host at **102% of host memory assigned to running VMs with 2.0 GiB of swap in use**, the same overcommitted/swapping condition noted as a plausible trigger in the earlier investigation.

Per the ledger, this specific test/signature (`watcher.touch` watchdog reboot on `TestBootstrapWithMgmtVLAN*`) has no prior entries, so it's not itself a previously-recorded recurring issue — but the broader pattern of `farfalle` running memory-overcommitted (100%+ assigned, active swap) and causing timing-sensitive failures across unrelated suites (`TestThreeNodesUpgrade`, `vtpm-isolation`, etc.) is well-documented as a recurring environmental problem in the ledger going back to at least 2026-11-17.
#### TestBootstrapWithLACPBondUsingOverrideJSON

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

No prior ledger entries mention LACP Bond at all, and the broader "watcher.touch stall / overcommitted host" pattern is already flagged in the ledger going back to 2026-11-17.

###### Root cause assessment

The EVE guest for this test booted normally through linuxkit shim startup (containerd → debug/edgeview/guacd/.../pillar/vector/vtpm/watchdog/wwan/xen-tools shims all connected by 03:38:16), but the console has produced **zero output since then** — no DHCP, no further pillar/agent logs — for the entire ~12-minute onboarding wait. On the SDN side, `dnsmasq`'s DHCP log for `network0` shows only the server starting (`DHCP, IP range 172.20.20.1--172.20.20.254`) with **no `DHCPDISCOVER`/lease ever recorded**, and the bond/eth0/eth1 interface counters show only ~30-70 packets total since boot (LACP/control-plane negotiation, not guest traffic) — consistent with `evetest eve ssh`/`info` failing with "no IP address detected"/"not onboarded". This is the same signature as agent/boot-stall before networking comes up, not a NIC-attach problem.

This plausibly shares the same root cause as the `TestBootstrapWithMgmtVLAN`/`TestBootstrapWithMgmtVLANUsingOverrideJSON` failures already investigated earlier in this same run: those showed an explicit watchdog self-reboot (`250 /run/watcher.touch` stale) after an identical "boots fine, then silently stalls before network comes up" pattern. Here the device hasn't (yet) produced a watchdog-reboot message, but it's stuck in the identical silent/no-network state for far longer than the 250s watchdog threshold, on the same broker/host (`farfalle`) and even the same client session (`037275fa`) that ran those earlier MgmtVLAN failures. `evetest broker status` currently still shows `farfalle` at **102% of host memory assigned to running VMs with 2.0 GiB of swap in use** — the same overcommit condition implicated as a likely contributing factor in those earlier failures.

Per the ledger, this specific test (`TestBootstrapWithLACPBond*`) has no prior recorded occurrences, so it's not itself a known/recurring signature — but the broader `farfalle`-overcommitted/timing-sensitive-boot-stall pattern is a well-documented recurring environmental issue dating back to at least 2026-11-17.
#### TestBootstrapWithNetworkBoot

##### Failure

```
failed to onboard device "edge-dev": context deadline exceeded
```

##### Claude's conclusion

###### Root cause assessment

The EVE guest for this test (network-boot variant) actually pulled its install image fine over the SDN — the bridge/veth counters show ~1.13M packets and ~580MB of traffic each way, consistent with a successful PXE/HTTP network boot — and the console log shows a completely normal boot with all linuxkit shims (containerd → debug → edgeview → … → pillar → vtpm → watchdog → wwan → xen-tools) connecting cleanly through `04:04:25`. It then went silent and was killed by EVE's own internal watchdog: `Rebooting EVE. Reason: Watchdog report for IMGA ... at 2026-11-29T04:10:29Z: 2 /run/scepclient.touch`, i.e. the `scepclient` agent stopped kicking its liveness file before the device ever got far enough to onboard with the controller.

This is the same failure *class* as the earlier `TestBootstrapWithMgmtVLAN` / `TestBootstrapWithMgmtVLANUsingOverrideJSON` / `TestBootstrapWithLACPBondUsingOverrideJSON` failures already investigated in this run: a clean boot through shim startup followed by a silent stall severe enough to trip the 250s+ watchdog, with no DHCP/onboarding activity ever reaching Adam. The only difference is which agent's touch file was caught stale (`scepclient` here vs. `watcher` there) — consistent with a scheduling/stall problem affecting whichever agent happens to be checked at the time, rather than a bug specific to one agent. `evetest broker status` right now shows `farfalle` still running 13/16 VMs with 64.0 GiB assigned against 62.8 GiB available (**102% of host memory**) and 2.0 GiB of swap in use — the identical overcommit/swap condition implicated as the likely trigger in those earlier failures in this same run.

Per the ledger, `TestBootstrapWithNetworkBoot` itself has no prior recorded occurrences (not a known/recurring signature for this specific test), but the broader `farfalle` host-overcommit-causing-watchdog-stalls pattern is a well-documented recurring environmental issue dating back to at least 2026-11-17, and this run alone has now produced four instances of it across different `TestBootstrapSuite` subtests.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"69R3JUKN"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd10"}  storageList:{device:"nbd12"}  storageList:{device:"nbd8"}  storageList:{device:"nbd13"}  storageList:{device:"nbd6"}  storageList:{device:"nbd5"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd7"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/hostfs"  total:282}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd3"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"nbd0"}  storageList:{device:"nbd9"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd4"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault"}  bootTime:{seconds:1795917877}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr46209074407-17.0.1-lts-174-gdda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"0ab3d71a-2169-43a0-9453-bec882f7541a"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-pr46209074407-17.0.1-lts-174-gdda4c4c7-kvm-amd64 at 2026-11-29T02:03:53.192321068Z\n"  lastRebootTime:{seconds:1795917833  nanos:327140624}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795918064  nanos:362816664}  lastFailed:{seconds:1795918083  nanos:205488999}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795918083  nanos:205279711}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"22c72d87-c049-411a-9b75-3d0337f81f6f"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795918064  nanos:362816664}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795917801  nanos:982745945}  lastFailed:{seconds:1795918099  nanos:189977479}  lastSucceeded:{seconds:1795917977  nanos:762312362}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795918102  nanos:305375117}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"22c72d87-c049-411a-9b75-3d0337f81f6f"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795917801  nanos:982745945}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795918102  nanos:305374798}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795917916  nanos:231590904}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"#\xfb\x9as-0\x9c\x11m)#\x85\xb5B%\xdc\xcfO%\xe6\x82L֭0\x94yJ٨z\x19"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Live evidence confirms the identical mechanism documented across every nightly run since 2026-11-17. `DevicePortConfigList/global.json` on the paused device shows two DPC entries: the new cycle-1 entry (`TimePriority 02:07:44`, `PNAC.Enabled:false`, the disable/pre-auth-VLAN step) never validates (`LastSucceeded: 0001-01-01`), failing with "context deadline exceeded" because it can't reach `adam.evetest` from the pre-auth VLAN (`src IP 172.20.20.123`); so `dpcmanager` stays pinned at `CurrentIndex:1` on the stale prior DPC (`TimePriority 02:03:21`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself keeps failing SCEP enrollment lookups since the cert was already removed in the test's step 1. `ip -4 addr show eth0` confirms the interface is still at `172.20.10.123/24`, the authenticated VLAN — it never moved to pre-auth — so the test's 3-way `Eventually` condition (cert removed + PNAC disabled + pre-auth VLAN simultaneously) can never hold, producing the 300s timeout.

This is a long-standing, known/recurring issue per `live-ledger.md`, first identified 2026-11-17 and recurring in essentially every nightly run since (through the most recent entries on 2026-11-26 and 2026-11-27), affecting both `TestPNACWithoutProxy` and `TestPNACWithProxy`. Tonight's failure is a continuation of that same unresolved bug, not a new regression. No PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"84EBG0I4"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd0"}  storageList:{device:"nbd4"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd3"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd13"}  storageList:{device:"nbd14"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/status"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd12"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/hostfs"  total:282}  storageList:{device:"nbd15"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd5"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/newlog"}  bootTime:{seconds:1795920265}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr46209074407-17.0.1-lts-174-gdda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"8b92d379-97f9-4b24-b9fe-2b08c8fe947e"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-pr46209074407-17.0.1-lts-174-gdda4c4c7-kvm-amd64 at 2026-11-29T02:43:40.316387346Z\n"  lastRebootTime:{seconds:1795920220  nanos:511884751}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795920439  nanos:404017218}  lastFailed:{seconds:1795920455  nanos:866509699}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795920455  nanos:866270443}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e833332d-0e60-4e6a-a894-a73c2f863411"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795920439  nanos:404017218}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795920189  nanos:61982551}  lastFailed:{seconds:1795920471  nanos:657772740}  lastSucceeded:{seconds:1795920352  nanos:965610405}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795920475  nanos:328596369}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e833332d-0e60-4e6a-a894-a73c2f863411"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795920189  nanos:61982551}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795920475  nanos:328595736}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795920304  nanos:542329121}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"#\xfb\x9as-0\x9c\x11m)#\x85\xb5B%\xdc\xcfO%\xe6\x82L֭0\x94yJ٨z\x19"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This confirms it's the long-standing, known/recurring PNAC-disable/DPC-fallback bug, first identified 2026-11-17 and recurring in essentially every nightly run since (through 2026-11-27 per the ledger).

**Root cause:** `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the identical oscillation as every prior occurrence: the new cycle-1 DPC entry (`TimePriority 02:47:19`, `PNAC.Enabled:false`, the disable/move-to-pre-auth-VLAN step) never succeeds (`LastSucceeded: 0001-01-01`) because it can't reach `adam.evetest` from the pre-auth VLAN (`src IP 172.20.20.123`, "context deadline exceeded"). `dpcmanager` therefore stays pinned at `CurrentIndex:1` on the prior DPC (`TimePriority 02:43:09`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself keeps failing SCEP enrollment lookups since the cert was already removed. `ip -4 addr show eth0` confirms the interface is still at `172.20.10.123/24`, the authenticated VLAN — it never moved to pre-auth — so the test's 3-way `Eventually` condition can never hold simultaneously, producing the 300s timeout.

This shares the exact same root cause as the `TestPNACWithoutProxy` failure already investigated earlier in this very run (`live-investigation.md`), and per `live-ledger.md` it's a known, long-standing, unresolved issue affecting both `TestPNACWithProxy` and `TestPNACWithoutProxy` on nearly every nightly run since 2026-11-17 (most recently 2026-11-26/27). Tonight's failure is a continuation of that same unresolved bug, not a new regression. No PR diff was supplied, so no relatedness verdict applies.
#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7796  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"98XKWMIL"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.5.25:53"  DNSservers:"10.35.6.25:53"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd13"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd8"}  storageList:{mountPath:"/hostfs"  total:282}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd15"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd3"}  storageList:{device:"nbd9"}  storageList:{device:"nbd10"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd4"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd7"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda"  total:65536}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd11"}  bootTime:{seconds:1795922751}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr46209074407-17.0.1-lts-174-gdda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"fd49306c-d786-4538-8806-6216a0320c7b"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-29T03:26:38.624673475Z"  lastRebootTime:{seconds:1795922798  nanos:624673475}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795922838  nanos:785110308}  lastSucceeded:{seconds:1795923218  nanos:588566276}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795923157  nanos:406915762}}  usage:PhyIoUsageMgmtOnly  networkUUID:"7d6ca10b-d1b0-48bd-b22f-2c307aacfac4"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795922838  nanos:785110308}}  pnac_status:{}}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795923218  nanos:587653160}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"4b01651c-4710-4b41-a33e-1d44267f9148"  cost:2  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795922838  nanos:785110308}}  pnac_status:{}}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1795923218  nanos:580194651}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"98018a1f-86ae-44ee-a294-398483850326"  cost:1  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795922838  nanos:785110308}}  pnac_status:{}}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.6.25:53: skipped nameserver 10.35.6.25: DNS server is from a different network"  timestamp:{seconds:1795923218  nanos:579884437}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"49544439-ef46-47fe-9e7f-a20bbcfcc9b3"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795922838  nanos:785110308}}  pnac_status:{}}}}  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795922827  nanos:924143875}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"#\xfb\x9as-0\x9c\x11m)#\x85\xb5B%\xdc\xcfO%\xe6\x82L֭0\x94yJ٨z\x19"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1795922834  nanos:727521014}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

Live evidence on the paused device shows this is not a transient timeout but a genuinely stuck port: `eth2`'s `DevicePortConfigList`/`DeviceNetworkStatus` (`/run/nim/DeviceNetworkStatus/global.json`) carries an explicit controller-pushed DNS override (`DhcpConfig.DNSServers:[10.35.7.25]`, `IgnoreDhcpDNSConfig:true`) and its `NetworkPortStatus.DNSServers` does show `["10.35.7.25"]`, yet every single controller connectivity test on `eth2` from the very first attempt at `03:27:14` through the latest at `03:35:41` (8+ minutes, spanning the entire 420s test timeout) fails identically with `"interface eth2: no DNS server available"` (`LastSucceeded` stuck at `0001-01-01`). This is the `controllerconn.prepareHTTPClientConfig` → `types.GetDNSServers` path returning an empty list for `eth2` despite the port's status clearly listing a DNS server — i.e. `eth2` never achieves a healthy/successful DPC test, which blocks the test's `Eventually` condition ("all four ports have expected DNS servers ... DPC is healthy") from ever holding. By contrast, `eth3`'s concurrent error (`"DNS server is from a different network"`, using a DNS server borrowed from `eth1`'s pool) matches what the test explicitly expects ("eth3 has DNS resolution error"), so `eth3` is not the blocker — `eth2`'s unexpected, persistent "no DNS server available" is.

This is a distinct mechanism from the `TestPNACWithoutProxy`/`TestPNACWithProxy` failures already investigated earlier in this same run (those are about `dpcmanager` failing to promote a new PNAC-disable DPC because it can't reach the controller from the pre-auth VLAN); it only shares the surface theme of "DNS/DPC testing," not the same root cause. It also does not appear in `live-ledger.md` at all for `TestDNSFunctionality` or for this `"no DNS server available"` pattern, so this looks like a new/previously-unrecorded failure rather than a known recurring one. Broker host load/memory are healthy (8% CPU, 27GB free RAM), ruling out environment overcommit as a contributing factor. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.001004387s (excluding download) waiting for app "2738290d-8ad3-40ee-9e49-d2c52a3ca1af" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Good, this confirms the datastore config itself resolved fine, isolating the problem to the resolve-config publish step as identified in code.

**Root cause:** Live evidence on the paused device (`edge-dev`) confirms `ContentTreeStatus` for `acl-app-1-image` (`ef4adee9-0fc3-448b-afab-ae3b1314693f`) is permanently stuck at `State:101` (RESOLVING_TAG) with an empty `ContentSha256`, and `volumemgr`'s logs show `MaybeAddResolveConfig(...) Done` twice (02:48:24 and 02:52:05) — yet `/run/volumemgr/ResolveConfig/` on disk is completely empty, so `downloader` never received anything to resolve. Reading `pkg/pillar/cmd/volumemgr/handleresolve.go`, `publishResolveConfig()` discards the error returned by `pub.Publish()`; and `types.ResolveConfig.Key()` (`pkg/pillar/types/resolvertypes.go:26-28`) builds the pubsub key by directly embedding `RelativeURL` (here `lfedge/evetest-ubuntu-ctr:1.0`, which contains a `/`). The socketdriver's `Publish()` (`pkg/pillar/pubsub/socketdriver/publish.go:51-53`) explicitly rejects any key containing a slash (`"key(...) must not contain slashes"`), so the write silently fails and the resolve request is dropped on the floor — `zedbox` stays alive the whole time, consistent with a silently-dropped request rather than a crash or hang. This is the same known, long-recurring failure documented in the ledger: `TestLocalNetInstanceACLsWithFlowLog`/`acl-app-1` hitting `RESOLVING_TAG` with no `ResolveStatus`, first seen 2026-11-15 and recurring on 2026-11-17, 2026-11-23 (twice), 2026-11-26/27, and again last night (2026-11-28, run #68) — tonight is at least the 7th occurrence, not a new regression. (Earlier ledger entries guessed at a missing-context-timeout cause; the slash-in-pubsub-key silent-failure mechanism identified here is a more precise, concrete explanation of the same symptom and is consistent across all occurrences since any OCI image reference with a namespace/repo slash would trigger it.)

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms, live, the exact same deadlock pattern documented repeatedly in the ledger. No PR diff was given, so I'll skip the RELATED line.

**Root cause:** This is the recurring `zedkube`/`zedmanager` failover-detection deadlock. Live evidence on `edge-dev2` (where `failover-purge-app`, UUID `c83e9466-...`, failed over after `edge-dev1` was powered off at 03:25:26) shows `kubectl get vmirs,vmi,pods -n eve-kube-app` returning zero objects on both `edge-dev2` and `edge-dev3`, while `zedbox` logs loop indefinitely with `zedkube.checkAppsStatus` reporting `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` and `zedmanager.getKubeAppActivateStatus`/`publishAppInstanceStatus` permanently stuck at `onTheDevice false`/`suppressed`, still looping well past the 900s timeout. Because the post-failover/post-purge app is never recognized as scheduled on the new node, no new-generation domain config is ever handed to `domainmgr`, so no VMIRS of any generation is created — exactly matching the test's `expected exactly one VMIRS for the app, found []` failure.

Per `live-ledger.md`, this exact "zero VMIRS" variant of this bug in `TestVMAppPurgeDuringFailover` has been recurring on nearly every nightly run since it was first identified on 2026-11-15/2026-11-19 (with a related "stale generation-0 survives" variant also dating to 2026-11-15), so this is a continuation of a known, long-standing, unfixed issue rather than a new regression. It does not share a root cause with the other failing suites in this same run (`TestDNIDandBackupDNID`, `TestVMIRSStrandedReplicasRecovery` are separate tests). No PR diff was supplied for this investigation, so no relatedness verdict is given.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for app "f34d0440-7315-4565-b726-2589937c6e0d" to be scheduled in cluster "test-cluster"
```

##### Claude's conclusion

No prior ledger entry matches this exact Longhorn-engine-stall signature. I have enough evidence to write the conclusion.

###### Root cause

This is a **new failure signature** for `TestThreeNodesUpgrade`, distinct from the test's three previously-documented recurring causes (k3s single-node-bootstrap race, Proxmox `qmcreate` ZFS-lock timeout, and the `FindDeviceHostingApp` stale-node harness bug) — all three cluster nodes did join correctly this time (`nodes-are-ready` checkpoint reached at 03:42:10) and no ZFS-lock errors appear. The actual block is on the Kubernetes/storage side: app `upgrade-app`'s (`f34d0440…`) root-volume CDI-upload pod has sat `ContainerCreating` on `edge-dev3` since 03:42:47, with `kubectl describe pod` showing repeated `FailedAttachVolume: ... DeadlineExceeded` for its Longhorn PVC `pvc-939fcc3e…`. Live inspection of the Longhorn `Volume`/`Engine` CRs shows the volume controller logged `"Volume got new owner edge-dev3"` and `"Engine got new owner edge-dev3"` once at 03:42:43/47 and then never progressed again — the `Engine` CR is permanently stuck at `desireState: stopped` / `currentState: stopped` with an empty `nodeID`, so the engine process was never actually started even though 2 of 3 replicas came up healthy. This left pillar's `volumemgr` on the designated node (`edge-dev1`) permanently parked in `CREATING_VOLUME` (confirmed via `evetest eve app-info`), which is exactly why `FindDeviceHostingApp`/`WaitUntilAppIsRunning` (`edgecluster.go:305`) timed out. CPU/memory on all three nodes and the Proxmox host are normal (host at 11% CPU, no swap pressure), ruling out resource starvation as the trigger — this looks like a genuine stall in Longhorn's engine-controller reconciliation loop rather than an environment issue. The ledger's closest match is a different test (`TestMgmtProxy`, "first occurrence" entry) with the same outward error message but a different root mechanism (a pillar-side `virtctl`/CDI-uploadproxy 503 retry-exhaustion bug, not a stuck Longhorn `Engine` CR) — so while the *symptom* ("Timed out waiting for app to be scheduled") has appeared before for a different test, this specific Longhorn-engine-never-starts mechanism is not recorded anywhere in the ledger and appears to be new.

## [2026-11-28 -- 0.0.0-17.0-stable-dda4c4c7 (run #68)](https://github.com/lf-edge/eve/actions/runs/46090838046)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/68/)

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"AGBAZJ2E"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd7"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd4"}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{device:"nbd2"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd14"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd8"}  storageList:{device:"nbd1"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd3"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/newlog"}  bootTime:{seconds:1795829631}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-dda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"54382280-fb2b-47c4-9cb8-1e4e44903e6d"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dda4c4c7-kvm-amd64 at 2026-11-28T01:33:06.326835123Z\n"  lastRebootTime:{seconds:1795829586  nanos:483890612}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795829839  nanos:731680453}  lastFailed:{seconds:1795829856  nanos:326471680}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795829856  nanos:326318475}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"68426180-9a1d-411e-99ae-6155cd722268"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795829839  nanos:731680453}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795829552  nanos:805930489}  lastFailed:{seconds:1795829872  nanos:373518510}  lastSucceeded:{seconds:1795829749  nanos:351347329}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795829876  nanos:98780344}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"68426180-9a1d-411e-99ae-6155cd722268"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795829552  nanos:805930489}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795829876  nanos:98780184}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795829671  nanos:774374844}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xd3\x12\x82_3\x92\n7\x8e]\x05\xa0\x80zH\x15\xe0\xfe\x82-o֩q\xb9ݝ\xc2\xd8ꧼ"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This confirms the identical known pattern, live on the current paused device.

Root cause: the live `DevicePortConfigList/global.json` on the paused device shows the exact same stuck state documented in the ledger — `CurrentIndex:1` sits on the older DPC (`TimePriority 01:32:32`, `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), while the newer disable-PNAC DPC (`TimePriority 01:37:19`, `PNAC.Enabled:false`) has `LastSucceeded: 0001-01-01` and keeps failing with "context deadline exceeded" trying to reach `adam.evetest` from the pre-auth VLAN (src IP `172.20.20.123`), so `dpcmanager` never promotes it and the port never moves off the authenticated VLAN. This exact mechanism (new disable-PNAC DPC unreachable from pre-auth VLAN → fallback to stale PNAC-enabled DPC → cert-enrollment error) is documented in `live-ledger.md` as a known, recurring issue affecting `TestPNACWithoutProxy`/`TestPNACWithProxy` in essentially every nightly run since it was first identified on 2026-11-17, most recently confirmed on 2026-11-26 (run #57) and 2026-11-27 (run #63). Tonight's failure is a continuation of that same long-standing, unresolved issue, not a new regression — no PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"YOPPYD9C"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd4"}  storageList:{device:"nbd5"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd6"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd11"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd15"}  storageList:{device:"nbd3"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd2"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd8"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/hostfs"  total:281}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd0"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  bootTime:{seconds:1795832025}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-dda4c4c7-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"64cb4151-8b3b-47de-91b5-5fda2a4b8ceb"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dda4c4c7-kvm-amd64 at 2026-11-28T02:13:00.607185808Z\n"  lastRebootTime:{seconds:1795831980  nanos:784784824}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795832197  nanos:804545022}  lastFailed:{seconds:1795832214  nanos:995010488}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795832214  nanos:994795424}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1065d66e-41a0-4729-bbe6-724defb3dd93"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795832197  nanos:804545022}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795831949  nanos:441586941}  lastFailed:{seconds:1795832230  nanos:739765846}  lastSucceeded:{seconds:1795832104  nanos:314098791}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795832233  nanos:627889523}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1065d66e-41a0-4729-bbe6-724defb3dd93"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795831949  nanos:441586941}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795832233  nanos:627889350}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795832071  nanos:100350696}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xd3\x12\x82_3\x92\n7\x8e]\x05\xa0\x80zH\x15\xe0\xfe\x82-o֩q\xb9ݝ\xc2\xd8ꧼ"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This is the same known, recurring PNAC-disable/DPC-fallback bug already investigated for `TestPNACWithoutProxy` earlier in this very run, now recurring in the `WithProxy` variant.

**Root cause:** On the paused device, `/persist/status/nim/DevicePortConfigList/global.json` shows `CurrentIndex:1`, meaning NIM is stuck on the *older* DPC (`TimePriority=2026-11-28T02:12:29Z`), which still has PNAC enabled and references SCEP profile `"new-scep-profile"` — the zedagent status confirms `pnac_status.err: "No certificate enrollment status found for SCEP profile \"new-scep-profile\""`. The *newer* disable-PNAC DPC (`TimePriority=2026-11-28T02:16:37Z`, index 0) has `LastSucceeded: 0001-01-01` (never succeeded) and repeatedly fails with `context deadline exceeded` reaching `adam.evetest` from the pre-auth VLAN IP `172.20.20.123` — because that DPC can only reach the controller once PNAC is actually disabled and the switch port moved to the pre-auth VLAN, but DPC testing itself needs controller connectivity to be marked successful, so it never gets promoted and NIM falls back to the stale PNAC-enabled config.

Per `live-ledger.md`, this exact oscillation has affected `TestPNACWithProxy`/`TestPNACWithoutProxy` in nearly every nightly run since it was first identified on 2026-11-17, most recently confirmed again earlier tonight for `TestPNACWithoutProxy`. This is a long-standing, unresolved, known/recurring issue, not a new regression — no PR diff was supplied, so no relatedness verdict applies.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00066015s (excluding download) waiting for app "f55e7e99-3f15-49c6-a7c1-7fdb06f65102" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

zedbox is alive and not watchdog-restarted, consistent with a wedged goroutine rather than a crash.

###### Root cause

The content tree `acl-app-1-image` (`be623fa5-f598-4e52-8a92-e927458e34e3`, `lfedge/evetest-ubuntu-ctr:1.0`) is stuck in `State:101` (RESOLVING_TAG) with empty `ContentSha256`, and `/run/downloader/ResolveStatus/` has no entry for it — the resolver goroutine never published a result (success or error). `zedbox` (pid 2926) is still alive and not watchdog-restarted, so this is a wedged tag-resolve HTTP call, not a crash — matching the app's `AppInstanceStatus` which is likewise parked at `State:101` waiting on the volume.

This is the identical, extensively documented signature in `live-ledger.md`: the same test (`TestLocalNetInstanceACLsWithFlowLog`/`acl-app-1`) hitting `RESOLVING_TAG` with no `ResolveStatus` has recurred repeatedly — first attributed to a missing timeout/deadline in the downloader's tag-resolve path (`resolveconfig.go`/`resolveimg.go`/`syncop.go` lacking a `context` import) on 2026-11-15 (run #19), and recurring again on 2026-11-17, twice on 2026-11-23 (run #42, against this exact test/app), and again on 2026-11-26/27. Tonight's occurrence is at least the 6th instance of this same known, unfixed bug, not a new regression.

No PR diff was given for this investigation, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host load/memory look fine (75% VM memory assigned, no heavy swapping) — not an obvious environment-driven flake.

**Root cause:** Live inspection on `edge-dev3` (where `failover-purge-app` failed over after `edge-dev1` went down) shows `kubectl get vmirs,vmi,pods -n eve-kube-app` returning zero resources on both `edge-dev2` and `edge-dev3`, while `zedbox` logs loop indefinitely on `zedkube.checkAppsStatus` reporting `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` and `zedmanager.getKubeAppActivateStatus` logging `onTheDevice false`/`publishAppInstanceStatus ... suppressed`, alongside the kubevirt backend repeatedly confirming the app "absent." This is the same `zedkube`/`zedmanager` failover-detection deadlock — the purge after failover never gets recognized as scheduled on the new node, so no new-generation domain config is ever handed to `domainmgr` and no VMIRS of any generation is created, leaving the test's 900s wait for exactly one VMIRS unsatisfiable. Per `live-ledger.md`, this exact "zero VMIRS" variant of this bug in `TestVMAppPurgeDuringFailover` has recurred on nearly every nightly run since it was first identified on 2026-11-15/2026-11-19, so tonight's failure is a continuation of a known, long-standing, unfixed issue rather than a new regression. Broker host status shows normal load/memory (no swapping, 75% VM memory assigned), so this doesn't appear to be an infra/environment-driven flake. No PR diff was supplied, so no relatedness verdict is given.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 306.897s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: 
Unexpected error:
    <*fmt.wrapError | 0x37f24c1691c0>: 
    unable to reach app "6c953528-e3cb-4dd5-a5a9-75d33962cf4e" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"6c953528-e3cb-4dd5-a5a9-75d33962cf4e\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x37f24c7918a0>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live SSH diagnostics (via extracted `persist-newlog/keepSentQueue` on the paused device) confirm the identical `zedmanager.checkLowPriorityApps` gating bug documented in the ledger: after the latest reboot cycle, `checkLowPriorityApps` (`zedmanager.go:722`) correctly loads `activeMap` containing the sole app `vtpm-identity` (`6c953528-e3cb-4dd5-a5a9-75d33962cf4e`) from `activeapp.LoadActiveAppInstanceUUIDs`, but keeps re-logging `check low priority apps: map[6c953528-...:{}]` every 5s from at least `02:34:35` through `02:36:40` — since it's the only entry in `activeMap` and not yet running, `runningCount >= len(activeMap)` can never be satisfied. The app is only allowed to activate (`doUpdate: active app instance UUID` → `doActivate`) at `02:36:45`, and `RUNNING`/reachable network state appears at `02:36:46` (`bootTime: 1795833406`). This lines up with the hardcoded `waitForAppsToStartTimeout = 5 * time.Minute` fallback in `pkg/pillar/cmd/zedmanager/zedmanager.go`, so SSH to `172.20.20.123:2222` had no reachable endpoint for roughly 5 minutes after reboot — comfortably exceeding the test's 306.9s `Eventually` budget.

This is a known, long-recurring issue: per `live-ledger.md`, this exact `checkLowPriorityApps`/`waitForAppsToStartTimeout` mechanism on `TestAppVTPMIdentitySurvivesReboots` has previously recurred on 2026-11-18, -20, -23, -24, and -25 — tonight is at least the 6th consecutive occurrence of this same unresolved zedmanager bug, not a new regression. It doesn't appear to share a root cause with any other suite failure in this run (no other `TestSecuritySuite` failures were reported tonight). No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.016354381s (excluding download) waiting for app "72832e16-11d3-42f6-adc3-9fe739eb7ce8" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: HALTING)
```

##### Claude's conclusion

###### Root cause

This is the same known `TestEVEUpgradeKubevirtToKubevirt` bug documented repeatedly in the ledger. Live `domainmgr` logs on `edge-dev` show `doActivate` for `upgrade-test-app` hit `failed calling webhook "virtualmachinereplicaset-validator.kubevirt.io": ... dial tcp 10.43.165.149:443: connect: connection refused` at 02:31:10 (right after the post-baseos-upgrade reboot cycle, while `virt-api`'s pod sandbox was being recreated), driving the app to `HALTING`. `kubectl get pods -n kubevirt` now shows `virt-api` healthy and `Running` (1 restart, ~10m ago), but `kubectl get vmi,vm,vmirs -A` returns "No resources found" — no VM/VMI/VMIRS was ever (re)created. `domainmgr`'s log since the single webhook failure shows only a `maybeRetryBoot(72832e16-...) N remaining` countdown ticking down every few seconds (196 → 43 and falling) with no further `handleCreate`/`doActivate`/webhook-call attempt, meaning the retry timer is counting down but never re-driving actual VMIRS/VMI creation even though the webhook backend has been reachable again for minutes.

This exact signature (one-shot webhook failure right after post-upgrade reboot + retry countdown that never re-attempts creation) is extensively recorded in `live-ledger.md` as a known/recurring issue for this specific test, first seen 2026-11-19 and reproduced again on 2026-11-22 and in multiple runs since — tonight's occurrence is a continuation of that same long-standing `domainmgr` retry-logic bug, not a new regression. The broker (`farfalle`) shows modest CPU load (8%, load ~6.5/40 CPUs) though VM memory is overcommitted at 111% of host RAM; this isn't clearly implicated here since the failure mode (stuck countdown, no retry) matches the known code-level bug rather than a resource-starvation symptom. No PR diff was supplied, so no relatedness verdict is given.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev2")
```

##### Claude's conclusion

This confirms the exact same race condition documented previously: all three nodes independently hit "Single node mode prepare config.yaml" within the same second (02:52:43–02:52:44), each bootstrapping its own single-node k3s instead of joining a shared cluster.

Root cause: Live evidence shows all three nodes (`edge-dev1`, `edge-dev2`, `edge-dev3`) independently fell into k3s single-node bootstrap mode — `/persist/kubelog/k3s-install.log` on all three shows `First time for k3s install` / `Single node mode prepare config.yaml for <node>` within the same second (02:52:43–02:52:44), confirming `cluster-init.sh`'s first-boot check lost the race against zedkube processing the `EdgeNodeClusterConfig` on every node. `evetest cluster info` corroborates this live: each node reports its own distinct `node_id` and only itself in its node set (though sharing the same `cluster_id`), with storage health flapping between `SERVICE_STATUS_HEALTHY`/`SERVICE_STATUS_FAILED` — consistent with each node independently standing up its own full kubevirt/longhorn stack, which is why `evetest status` reports "Timed out waiting for cluster nodes to become ready" on `edge-dev2`.

This is unrelated to the earlier `TestEVEUpgradeKubevirtToKubevirt` failure investigated in this run (that was a one-shot webhook-connectivity/retry-countdown bug in `domainmgr`, a different test and mechanism). Per the ledger, this is a well-established **known, recurring issue** for `TestThreeNodesUpgrade` specifically — the identical "every node independently races into k3s single-node bootstrap mode before zedkube applies `EdgeNodeClusterConfig`" signature was first recorded 2026-11-19 (run #26) and has recurred repeatedly since (e.g. 2026-11-26/run #57), so tonight's failure is a continuation of that same long-standing `cluster-init.sh`/zedkube race, not a new regression.

## [2026-11-27 -- 0.0.0-17.0-stable-ef4e3b06 (run #63)](https://github.com/lf-edge/eve/actions/runs/45919994908)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/63/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15b0e80>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 205037, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x3ca20c7ac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x3ca20c7992c0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

Already confirmed above (ANCESTOR=no) — the fix commit is still absent from `17.0-stable`.

**Root cause:** Live inspection of `passthrough-app` on the paused device shows `state:RUNNING` with `assignedAdapters` correctly holding the directly-assigned `ethernet1` passthrough NIC, but `network:` only ever lists the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`) — never a 5th entry for the passthrough adapter — exactly matching the test's observed `len:4` vs expected `5`. This is the same known gap already documented in `live-ledger.md`: `pkg/pillar/cmd/zedagent/handlemetrics.go` builds `ZInfoApp.Network` only from the app's virtual VIF list and never merges `IoAdapterList`/passthrough adapters into it. The fix exists on master as commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), and `git merge-base --is-ancestor 979ea453c HEAD` confirms it is still **not** present on `17.0-stable` (current HEAD `ef4e3b063`). Per the ledger, this exact failure (and its sibling `TestNetworkAdapterPassthroughChange`) has recurred on essentially every nightly run since it was first identified on 2026-11-17, so tonight's failure is a continuation of that same known, unfixed backport gap — not a new regression or infra flake.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15b0e80>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 205037, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x3ca20c7ac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x3ca20c7992c0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Confirmed directly from the live device: the final state shows `assignedAdapters:{...name:"ethernet1"...}` (the passthrough NIC) correctly attached while `network:{devName:"vif0"...}` only ever carries the single virtual VIF — exactly matching the `len:1` vs expected `2` failure.

**Root cause:** This is the identical, already-confirmed missing-backport bug documented for `TestNetworkAdapterPassthrough` earlier in this same run (and extensively in `live-ledger.md`): `pkg/pillar/cmd/zedagent/handlemetrics.go` builds `ZInfoApp.Network` only from the app's virtual VIF list (`aiStatus.GetAppInterfaceList()`) and never merges `IoAdapterList`/passthrough adapters into it, so a directly-assigned NIC shows under `assignedAdapters` but never under `network`. The fix is commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") on master; `git merge-base --is-ancestor 979ea453c HEAD` confirms it's still absent from `17.0-stable` (current HEAD `ef4e3b063`), and `orderedAppNetworkEntries` (the helper the fix adds) is not present in `handlemetrics.go` on this branch. This is the exact `len:1→2` signature that the ledger shows recurring on essentially every nightly run since 2026-11-17, so it's a known, long-standing, unfixed backport gap shared with the earlier `TestNetworkAdapterPassthrough` failure in this run — not a new regression or infra flake.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"W6PHY7HD" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd7"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd14"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/hostfs" total:281} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/log"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd15"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"nbd5"} storageList:{device:"nbd6"} storageList:{mountPath:"/" total:3898} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/tmp"} bootTime:{seconds:1795741805} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-ef4e3b06-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"63d39ddf-eaa7-4250-92cc-19996b09478b" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-ef4e3b06-kvm-amd64 at 2026-11-27T01:09:23.27102509Z\n" lastRebootTime:{seconds:1795741763 nanos:263273608} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795741895 nanos:939705615} lastFailed:{seconds:1795741913 nanos:44461734} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795741913 nanos:44362236} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c3e44e99-275b-491a-b659-1ce3dfbf090e" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795741895 nanos:939705615}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795741733 nanos:427517988} lastFailed:{seconds:1795741928 nanos:105461886} lastSucceeded:{seconds:1795741859 nanos:387357788} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795741930 nanos:421684766} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c3e44e99-275b-491a-b659-1ce3dfbf090e" mtu:1500 config_source:{submitted_at:{seconds:1795741733 nanos:427517988}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795741930 nanos:421684570} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795741836 nanos:57754243} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"l\xd83\xa3\x19\xe5\xccx\x9c\xb5\x94ez\xc6Gf\xf3\x88\x0c=kn\xf8\x9d\xace\xa2׎*\u0094"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

This confirms the exact same known failure mode previously documented for run #57 on 2026-11-26.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` shows `dpcmanager` stuck at `CurrentIndex:1`, the older DPC (`TimePriority 01:08:53`, `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), rather than the newer cycle-1 disable DPC (`TimePriority 01:11:35`, `PNAC.Enabled:false`). The new disable-PNAC DPC has `LastSucceeded: 0001-01-01` and perpetually fails with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" — it can't reach the controller from the pre-auth VLAN to validate. So `dpcmanager` falls back to the stale PNAC-enabled DPC, which in turn now fails with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" because the enrolled cert was already removed as part of the disable cycle. `ip addr show eth0` confirms the interface is still on `172.20.10.123/24` (the authenticated VLAN), never moving to pre-auth, so the test's combined `Eventually` (cert removed + PNAC disabled + pre-auth VLAN) can never be satisfied and times out at 300s.

This is the identical mechanism documented in `live-ledger.md` for the prior run (2026-11-26, run #57), and per that entry it's a long-standing, unresolved, known/recurring issue affecting `TestPNACWithoutProxy`/`TestPNACWithProxy` in nearly every nightly run since first identified on 2026-11-17 — tonight is a continuation, not a new regression. No PR diff was supplied, so no relatedness verdict is given.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"QPVQR8DR" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/hostfs" total:281} storageList:{device:"nbd4"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd12"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd13"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd6"} storageList:{device:"nbd2"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd11"} storageList:{device:"nbd7"} storageList:{device:"nbd5"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd10"} storageList:{mountPath:"/" total:3898} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/vault"} bootTime:{seconds:1795744035} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-ef4e3b06-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"9a640b1c-ae47-48f9-87c2-633ff2374915" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-ef4e3b06-kvm-amd64 at 2026-11-27T01:46:33.358977207Z\n" lastRebootTime:{seconds:1795743993 nanos:350568836} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795744110 nanos:600715626} lastFailed:{seconds:1795744126 nanos:262952887} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795744126 nanos:262854049} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c308e413-ab50-4aff-836e-3735c125c417" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795744110 nanos:600715626}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795743962 nanos:31083458} lastFailed:{seconds:1795744141 nanos:353722473} lastSucceeded:{seconds:1795744089 nanos:707148190} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795744146 nanos:731566149} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c308e413-ab50-4aff-836e-3735c125c417" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795743962 nanos:31083458}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795744146 nanos:731565776} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795744067 nanos:711914309} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"l\xd83\xa3\x19\xe5\xccx\x9c\xb5\x94ez\xc6Gf\xf3\x88\x0c=kn\xf8\x9d\xace\xa2׎*\u0094"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

Confirmed: `eth0` is still at `172.20.10.123/24` (authenticated VLAN), never having moved to pre-auth, matching all prior occurrences exactly.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the same PNAC-disable/DPC-fallback oscillation: the new cycle-1 DPC (`TimePriority 01:48:30`, `PNAC.Enabled:false` — the disable/pre-auth-VLAN step) has `LastSucceeded: 0001-01-01` and permanently fails with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" because it can't reach the controller once moved to the pre-auth VLAN. `dpcmanager` is therefore pinned at `CurrentIndex:1` on the stale prior DPC (`TimePriority 01:46:02`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" since the enrolled cert was already removed earlier in the cycle. Live `ip -4 addr show eth0` confirms the interface is still at `172.20.10.123/24`, the authenticated VLAN — it never moved — so the test's 3-way `Eventually` (cert removed + PNAC disabled + pre-auth VLAN) can never be satisfied and times out at 300s.

This is the identical mechanism already documented in this same run's `live-investigation.md` for `TestPNACWithoutProxy` — same two DPC entries, same errors, same stuck `eth0`. Per `live-ledger.md`, this exact PNAC-disable/DPC-fallback oscillation is a long-standing, unresolved, known/recurring issue affecting `TestPNACWithProxy`/`TestPNACWithoutProxy` on nearly every nightly run since it was first identified on 2026-11-17 — tonight is a continuation of that same bug, not a new regression.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000647063s (excluding download) waiting for app "a7def26c-780c-4a6e-9ff7-4bddbc88aca9" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is loaded (83% of memory assigned, load avg 5.33 on 32 CPUs, 18% used) but not swapping/overcommitted critically — not an obvious infra cause. Everything points to the same known product bug.

**Root cause:** Live inspection confirms the exact known-recurring `TestFlowLog` failure signature. On the paused device, `flowlog-test-app`'s content tree (ID `36dfd184-a9f2-45f9-947a-e188bf954638`, image `lfedge/evetest-ubuntu-ctr:1.0`) is permanently wedged at `State:101` (`RESOLVING_TAG`) with empty `ContentSha256` and no `Error`, and `/run/downloader/ResolveStatus/` has no entry for it (only a stale `restarted` marker) — meaning the resolver goroutine never even published a status, consistent with hanging inside its first tag-resolve HTTP call against the registry. `zedbox` (pid 2884) is alive and not watchdog-tripped, confirming a wedge rather than a crash, and `pkg/pillar/cmd/downloader/resolveconfig.go`/`resolveimg.go`/`syncop.go` still have no `"context"` import on `17.0-stable`, so the OCI tag-resolve path still has no deadline on the underlying registry HTTP call.

This is a well-established, long-standing, recurring issue per `live-ledger.md`: the identical signature (RESOLVING_TAG, 5-minute timeout, no `ResolveStatus`, missing-`context` resolver) was first attributed here on 2026-11-15 (run #19), and has recurred repeatedly since — 2026-11-17, 2026-11-23 (twice, for both `TestFlowLog` and its sibling `acl-app-1`), and now 2026-11-26/27 — making tonight's occurrence at least the 6th instance of this same unfixed bug. Broker status shows the host is loaded but not swapping, so environment contention doesn't look like the driver. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

###### Root cause

Live inspection confirms the identical "zero VMIRS" deadlock already extensively documented in `live-ledger.md` for this exact test: `TestVMAppPurgeDuringFailover` powered off DNID node `edge-dev1` at 02:10:23, the app (`failover-purge-app`, UUID `2b6c056d-39e6-455e-b607-e7aa28ee2499`) failed over to `edge-dev3` at 02:19:14 and a purge was issued immediately after, then the test waited 900s and found no VMIRS. `kubectl get vmirs,vmi,pods -n eve-kube-app` on both `edge-dev2` and `edge-dev3` returns "No resources found" right now, and `edge-dev3`'s zedbox logs still show the permanent-suppression loop well past the 900s timeout (02:34:43): `zedkube.checkAppsStatus` repeating `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster` for the app, alongside `confirmedAbsent`/"failover-purge-app-2b6c0-1 confirmed absent" from the kubevirt hypervisor backend — so no new-generation domain config is ever handed to `domainmgr` and no VMIRS of any generation gets created.

Per `live-ledger.md`, this exact "zero VMIRS found" variant of the `zedkube`/`zedmanager` failover-detection deadlock in `TestVMAppPurgeDuringFailover` was first seen 2026-11-19 (run #26) and has recurred on nearly every nightly run since (including a related "stale generation-0 survives" variant dating to 2026-11-15) — tonight is simply the latest instance of this same long-standing, unfixed bug, not a new regression. It does not share a root cause with the other failures collected in this run's artifact directories (`TestDNIDandBackupDNID`, `TestVMIRSStrandedReplicasRecovery` are unrelated tests). `evetest broker status` shows the host at 97% VM-memory assignment and load ~6 on 32 CPUs, which is on the high side but not swapping heavily — not an obviously implicating environment factor, though the snapshot reflects current state rather than conditions at the time of failure. No PR diff was supplied for this investigation, so no relatedness verdict is given.

### TestNodeClusterSuite: failure analysis

#### TestMgmtProxy

##### Failure

```
Timed out waiting for app "2a0a9af7-7d39-46e6-80c2-f821f91e3370" to be scheduled in cluster "mgmtproxy-test-cluster"
```

##### Claude's conclusion

The third and final stray broad `/run/` grep (on edge-dev3) has also been killed after timing out. All three were superseded by the narrower, targeted searches I ran afterward, which already gave the evidence needed. The investigation is complete and the root-cause analysis already provided stands as final — no further action needed.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```

Timed out after 902.244s.
The function passed to Eventually failed at /evetest/tests/upgrade/cluster_upgrade_test.go:191 with:
Unexpected error:
    <*fmt.wrapError | 0x3c70b29ee3a0>: 
    unable to reach app "6d2ac2a8-edc2-4144-9255-3e4a5c94a84c" SSH on device "edge-dev1": no reachable endpoint among [172.20.20.226:2222]
    {
        msg: "unable to reach app \"6d2ac2a8-edc2-4144-9255-3e4a5c94a84c\" SSH on device \"edge-dev1\": no reachable endpoint among [172.20.20.226:2222]",
        err: <*errors.errorString | 0x3c70b236e230>{
            s: "no reachable endpoint among [172.20.20.226:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live inspection of `upgrade-app` (`6d2ac2a8-edc2-4144-9255-3e4a5c94a84c`) across all three nodes shows it's healthy, just not where the test is polling. On `edge-dev1` its `app-info` history ends in two consecutive `state:INITIAL` entries (no more BOOTING/RUNNING events after ~748236s), while `edge-dev3`'s `app-info` shows the same app reached `state:RUNNING` with pod IP `10.11.12.2` just afterward (`bootTime:1795748319`). This is the classic rolling-upgrade VMI eviction pattern: `edge-dev1` was cordoned/drained/rebooted for its baseos upgrade, the VMIRS evicted the app from it and rescheduled it onto `edge-dev3`, but the test's fixed SSH target (`cluster_upgrade_test.go:191`) kept polling `edge-dev1`'s `172.20.20.226:2222`, which genuinely has nothing listening for the app anymore — hence the 902s timeout.

This is the same mechanism already documented once before in the ledger under `TestThreeNodesUpgrade` (SSH-reach timeout against `edge-dev1:172.20.20.226:2222`, app actually relocated to `edge-dev2` in that case) — attributed there to a harness gap (fixed-device polling instead of resolving the node currently hosting a migrated app), similar to a recurring `FindDeviceHostingApp` bug seen for a different test. It is not one of the other previously-logged `TestThreeNodesUpgrade` failure modes (k3s single-node-bootstrap race, Proxmox `qmcreate` ZFS-lock timeout) — those have different signatures. Broker status shows the host at 105% memory overcommit but swap usage is low (0.5/8 GiB), so this doesn't look environment-driven tonight. No PR diff was supplied for this investigation.

## [2026-11-26 -- 0.0.0-17.0-stable-72bfb0ff (run #57)](https://github.com/lf-edge/eve/actions/runs/45732680763)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/57/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15b0ce0>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204989, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x2e71dd72c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x2e71dd728960>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

Confirmed: the fix commit is still unmerged to `17.0-stable`. This is the same known gap documented in the ledger since 2026-11-17.

**Root cause:** Live inspection of the paused device confirms the identical, known signature from the ledger — `AppInstanceStatus` for `passthrough-app` shows `State:RUNNING`, `IoAdapterList` correctly holding the directly-assigned `ethernet1` passthrough NIC, but `AppNetAdapters` only has the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`), exactly matching the test's observed `len:4` vs. the expected `5`. This is caused by `pkg/pillar/cmd/zedagent/handlemetrics.go` building `ZInfoApp.Network` only from the virtual VIF list, never merging in `IoAdapterList`/passthrough adapters. The fix exists on master as commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), but I confirmed via `git merge-base --is-ancestor` that it is **not** present on `17.0-stable`. Per `live-ledger.md`, this exact `TestNetworkAdapterPassthrough` failure (and its sibling `TestNetworkAdapterPassthroughChange`) has recurred on essentially every nightly run since 2026-11-17 — this is a confirmed, long-standing missing backport, not a new regression or flake.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15b0ce0>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204989, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x2e71dd72c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x2e71dd728960>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Live state confirms it exactly: `passthrough-app` reaches `state:RUNNING` with `assignedAdapters:{name:"ethernet1", ...}` correctly populated after the config change, but `network:` stays permanently at the single `vif0` entry — `ethernet1` never appears as a second `network` entry, matching the test's `len:1`/"to have length 2" timeout precisely.

**Root cause:** This is the identical, well-known missing-backport bug already investigated in this same run (as `TestNetworkAdapterPassthrough`, len:4→5) and extensively recorded in the ledger: `pkg/pillar/cmd/zedagent/handlemetrics.go`'s app-info/metrics publisher builds `ZInfoApp.Network` only from the app's virtual VIFs (`aiStatus.GetAppInterfaceList()`) and never merges passthrough (`IoAdapterList`) adapters into it, so a directly-assigned NIC always shows under `assignedAdapters` but never under `network`. The fix is commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") on master; `git merge-base --is-ancestor 979ea453c HEAD` confirms it is still absent from this `17.0-stable` branch (HEAD `bb1ffdcb8`). Per `live-ledger.md`, `TestNetworkAdapterPassthroughChange` with this exact len:1→2 signature has recurred on essentially every nightly run since the gap was first identified on 2026-11-17 — this is a known, long-standing, unfixed backport gap, not a new regression or flake, and it shares root cause with the `TestNetworkAdapterPassthrough` failure already investigated earlier in this same run.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"5ER4CO5I" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd14"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/vault"} storageList:{device:"vda" total:65536} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd9"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd13"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/hostfs" total:281} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd4"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd0"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/config" total:5} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"nbd12"} bootTime:{seconds:1795657819} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-72bfb0ff-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"3b94a762-0eaf-4f56-87d6-45f4c42d226c" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-72bfb0ff-kvm-amd64 at 2026-11-26T01:49:37.603095916Z\n" lastRebootTime:{seconds:1795657777 nanos:586137131} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795657963 nanos:393250606} lastFailed:{seconds:1795657979 nanos:781454244} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795657979 nanos:781282424} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"e3db5f65-9b42-4039-a141-89ab0c3a4c31" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795657963 nanos:393250606}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795657745 nanos:363986173} lastFailed:{seconds:1795657994 nanos:845282331} lastSucceeded:{seconds:1795657885 nanos:84317482} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795657997 nanos:234265806} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"e3db5f65-9b42-4039-a141-89ab0c3a4c31" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795657745 nanos:363986173}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795657997 nanos:234263306} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795657852 nanos:44921381} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x0f,\xaf\xa0\x1dɩlQ#ft\xb8\x10\x83k<\x86\xc8V\x11\xba\x90\x8f\xb9y+\xf0\xfe\xef\x08\xd7"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

Host load/memory looks nominal (86% VM memory assigned but not swapping heavily), so the environment isn't the likely cause here — this matches a product-level issue, not infra contention.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device confirms the same PNAC-disable/DPC-fallback oscillation documented extensively in the ledger: the new cycle-1 DPC (`TimePriority 01:52:43`, `PNAC.Enabled:false` — the disable/pre-auth-VLAN step) has `LastSucceeded: 0001-01-01` and permanently fails with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" because it can't reach the controller from the pre-auth VLAN. `dpcmanager` therefore stays on `CurrentIndex:1`, the stale prior DPC (`TimePriority 01:49:05`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails PNAC validation with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" since the enrolled cert was already removed as part of the disable cycle. Live `ip addr show eth0` confirms the interface is still at `172.20.10.123/24` (the authenticated VLAN) — it never moved to pre-auth — so the test's 3-way `Eventually` (cert removed + PNAC disabled + pre-auth VLAN, all simultaneously) can never be satisfied and times out at 300s.

Per `live-ledger.md`, this is a long-standing, unresolved, known/recurring issue affecting `TestPNACWithoutProxy` (and `TestPNACWithProxy`) in essentially every nightly run since it was first identified on 2026-11-17 through the most recent logged run on 2026-11-25 — tonight (2026-11-26) is a continuation of that same bug, not a new regression. Broker status shows the host is not overcommitted or swapping, ruling out an environment-contention cause. No PR diff was provided for this investigation, so no relatedness verdict applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"Y0I0E9FQ" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd2"} storageList:{device:"nbd9"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd8"} storageList:{mountPath:"/hostfs" total:281} storageList:{mountPath:"/persist/ingested"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"nbd13"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd1"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"} storageList:{device:"nbd4"} storageList:{device:"nbd6"} storageList:{device:"nbd10"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd5"} bootTime:{seconds:1795660095} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-72bfb0ff-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"6051f438-738e-4adc-b78b-d2103638ec87" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-72bfb0ff-kvm-amd64 at 2026-11-26T02:27:33.590301722Z\n" lastRebootTime:{seconds:1795660053 nanos:586358031} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795660252 nanos:129601488} lastFailed:{seconds:1795660268 nanos:328573893} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795660268 nanos:328471145} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"1fb2ac8f-4e57-4b14-9c53-d39d54674cc2" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795660252 nanos:129601488}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795660021 nanos:291032699} lastFailed:{seconds:1795660283 nanos:393264973} lastSucceeded:{seconds:1795660162 nanos:304844779} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795660285 nanos:711938249} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"1fb2ac8f-4e57-4b14-9c53-d39d54674cc2" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795660021 nanos:291032699}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795660285 nanos:711938117} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795660127 nanos:975645991} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x0f,\xaf\xa0\x1dɩlQ#ft\xb8\x10\x83k<\x86\xc8V\x11\xba\x90\x8f\xb9y+\xf0\xfe\xef\x08\xd7"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

Live evidence confirms this is the identical PNAC-disable/DPC-fallback oscillation already diagnosed for `TestPNACWithoutProxy` earlier in this same run. The new cycle-1 DPC (`TimePriority 02:30:52`, `PNAC.Enabled:false`) never succeeds (`LastSucceeded: 0001-01-01`) because it can't reach `adam.evetest` from the pre-auth VLAN IP `172.20.20.123` ("context deadline exceeded"), so `dpcmanager` stays on `CurrentIndex:1`, the stale prior DPC (`TimePriority 02:27:01`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`). Live `ip -4 addr show eth0` confirms the interface is still at `172.20.10.123/24` — the authenticated VLAN, never moved to pre-auth — so the test's 3-way condition can never hold simultaneously, producing the 300s timeout.

This shares the exact same root cause as the `TestPNACWithoutProxy` failure already investigated earlier in this run. Per `live-ledger.md`, this is a long-standing, unresolved, known/recurring issue affecting both `TestPNACWithProxy` and `TestPNACWithoutProxy`, first identified 2026-11-17 and recurring on essentially every nightly run since (11-17 through 11-25) — tonight's occurrence is a continuation of that same bug, not a new regression. No PR diff was given, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Host has normal load/memory and no overcommitment issue here — this failure is product-level, not environmental.

###### Root cause

**Known, recurring issue — not new.** After `edge-dev1` (the DNID) was powered off and the app failed over to `edge-dev2`, live inspection confirms `kubectl get vmirs,vmi,pods -n eve-kube-app` on both `edge-dev2` (the hosting node) and `edge-dev3` returns zero objects for app `failover-purge-app` (UUID `ac45f56c-f3e0-4764-b785-fbd57fdc1a62`). `zedbox` logs on `edge-dev2` are still looping live (through 02:35:53, well past the 900s timeout): `zedkube.checkAppsStatus` repeatedly reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` logs `onTheDevice false` continuously, and `publishAppInstanceStatus` stays permanently `suppressed: IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster` — so zedmanager never hands a new-generation domain config to domainmgr and no VMIRS is ever (re)created, exactly matching the `expected exactly one VMIRS for the app, found []` assertion. The purge counter record (`/persist/status/zedmanager/UuidToNum/ac45f56c....json`) shows it did bump to 1, so the purge itself was issued correctly; it's the post-purge recreation that's stuck.

This is the exact "zero VMIRS found" variant of the `zedkube`/`zedmanager` pod-name-matching failover-detection deadlock extensively documented in `live-ledger.md` for this exact test, first seen 2026-11-19 (run #26) and recurring on nearly every nightly run since (2026-11-20 through 2026-11-25, now again 2026-11-26) — a long-standing, unfixed product bug in `zedkube`'s failover/DNID detection logic, not a new regression or environmental flake. Broker status shows normal host load/memory, ruling out an infrastructure cause. No PR diff was provided, so no relatedness judgment applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIsolation

##### Failure

```

Timed out after 300.683s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:94 with:
Unexpected error:
    <*fmt.wrapError | 0x1e4352b92720>: 
    failed to execute script over SSH for app d96be41e-eb9b-4eb7-9cef-8f5132e10a28: Process exited with status 1 (stderr: )
    {
        msg: "failed to execute script over SSH for app d96be41e-eb9b-4eb7-9cef-8f5132e10a28: Process exited with status 1 (stderr: )",
        err: <*ssh.ExitError | 0x1e4350dbe040>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

**Root cause:** `domainmgr` on the device explicitly logged a vTPM setup failure for app `vtpm-isolation-b` (d96be41e) at 02:51:14: `Failed to setup vTPM ...: failed to launch vTPM instance: ... context deadline exceeded (Client.Timeout exceeded while awaiting headers)` — the RPC to the local vtpm-manager unix socket timed out. Instead of failing the app, `domainmgr` activated the domain anyway, and its live qemu readconfig (`/run/domainmgr/xen/xen1.cfg`) confirms there is no `tpmdev`/`tpm-tis` device at all for this domain, unlike the sibling app `vtpm-isolation-a` (55ffeb6c, xen2.cfg), whose config has a correctly wired `tpm-tis` device. So the guest for app b booted with no `/dev/tpm0`, which explains why SSH itself eventually succeeded (every retry logged "Connected... on attempt 1/3") while the script run over that SSH session kept exiting with status 1 for the full 5-minute `Eventually` window — it has nothing to write a TPM marker to. The broker host (`farfalle`) is memory-overcommitted (VMs assigned 111% of host RAM, 5 of 8 GiB swap in use) while this run was active, which is a plausible trigger for the local vtpm-manager RPC timing out under scheduling/swap pressure.

This is a different failure from the one recorded in the ledger — the ledger's recurring `TestAppVTPMIdentitySurvivesReboots` issue (seen 2026-11-18, -20, -23, -24, -25) is a `zedmanager`/`checkLowPriorityApps` activation deadlock after reboot, unrelated to vTPM launch itself. `TestAppVTPMIsolation` does not appear anywhere in the ledger, so this looks like a new/distinct failure, not a known recurring one. It doesn't appear to share a root cause with other failures in tonight's run either.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```

Timed out after 120.001s.
/persist/vault ext4-on-zvol must be mounted before writing test data
Expected success, but got an error:
    <*fmt.wrapError | 0x1746f2234b00>: 
    failed to execute script over SSH for EVE device edge-dev: Process exited with status 32 (stderr: time="2026-11-26T01:54:23Z" level=warning msg="DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2."
    )
    {
        msg: "failed to execute script over SSH for EVE device edge-dev: Process exited with status 32 (stderr: time=\"2026-11-26T01:54:23Z\" level=warning msg=\"DEPRECATION: The support for cgroup v1 is deprecated since containerd v2.2 and will be removed by no later than May 2029. Upgrade the host to use cgroup v2.\"\n)",
        err: <*ssh.ExitError | 0x1746f1926380>{
            Waitmsg: {status: 32, signal: "", msg: "", lang: ""},
        },
    }
```

##### Claude's conclusion

The code itself hasn't changed recently, consistent with this being a rare timing race rather than a regression from a recent commit on this branch.

###### Root cause

This is a genuine EVE-side race condition in `vaultmgr`'s first-boot ZFS vault setup, not an environment/infra problem. The device-level evidence: `vaultmgr`'s log at `01:50:18` shows `SetupDefaultVault failed ... Vault zvol format error: formatZvol dev:/dev/zvol/persist/vault, stdout:mke2fs 1.47.2: mkfs.ext4: No such device or address while trying to determine filesystem size`. `zfs list`/`zfs get` confirm the `persist/vault` zvol was created (txg 44, 32.1G, `volmode=dev`) and `lsblk` shows the backing `zd16` device exists, but `mountpoint -q /persist/vault` still fails live — the ext4 filesystem was never created, so nothing was ever mounted. The culprit is `CreateZvolVault` in `pkg/pillar/vault/handler_zfs.go:454-463`: `waitPath()` only does `os.Stat()` on the `/dev/zvol/...` symlink to confirm it exists, which is not sufficient proof the underlying zvol block device is actually sized/ready for `mkfs.ext4` — a benign race between the udev symlink appearing and the kernel finishing zvol initialization. Once `SetupDefaultVault` fails this way, there's no retry, so `/persist/vault` is permanently unmounted for the rest of the device's life, and the test's 2-minute poll for `mountpoint -q` times out by design.

This is unrelated to the other `TestVaultZvolTrimReclaimsBlocks` ledger entries (resource-starved `WaitForClusterNodeIsReady` timeouts, or fstrim under-reclaim from contention) — tonight's cluster actually came up quickly (~1m40s), and the failure happens later, at the vault-mount guard rather than the cluster-readiness or trim step. Searching the ledger for this error text (`No such device or address`, `formatZvol`, `SetupDefaultVault`) found no prior occurrences, so this appears to be the first recorded instance of this specific zvol-formatting race — not a previously known/recurring issue.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.001071719s (excluding download) waiting for app "3d79d1c2-d151-405e-8ed3-afbc43d21821" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same known wedged-resolver bug seen in prior nights. App-1's content tree (`19674788-48eb-46d9-ac18-431654f922bc`, image `lfedge/evetest-ubuntu-ctr:1.2`) started its OCI tag resolve at `03:12:36.779` (`oci syncOp` against the SDN registry `192.168.170.2:5000`) and then **never logged another line** — no success, no error, no retry — through the full 5-minute timeout (`03:17:36`). zedbox (pid 2853, 17 threads) is alive and not watchdog-tripped, and I confirmed live that both the device and SDN can reach the registry (`curl .../v2/` returns `200` from both sides now), so this is a silently wedged goroutine, not an actual network outage. Consistent with the ledger's prior analysis, `resolveconfig.go`/`resolveimg.go`/`syncop.go` in `pkg/pillar/cmd/downloader/` still don't import `context` (only `download.go`/`mdns.go` do) — the tag-resolve path has no deadline on the underlying registry call, so a hung connection or goroutine can wedge indefinitely with nothing to unstick it.

This is a known, recurring issue per `live-ledger.md`: the identical "stuck in `RESOLVING_TAG`, 5-minute timeout, wedged resolver with no `ResolveStatus`, no `context` import" signature was first attributed to this missing-timeout code path on **2026-11-15 (run #19)**, recurred **2026-11-17 (run #22)**, and appeared again on **2026-11-23 (run #42)** for this same test (`TestSwitchNIDeletedWithAppsAttached`). Tonight's occurrence is simply the latest instance of this same long-standing, unfixed bug in the downloader's OCI tag-resolve path.

No PR diff was provided for this investigation, so no relatedness judgment applies.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.021015204s (excluding download) waiting for app "8ed047d7-3c7d-4fc9-b46d-1eb0e3e3b177" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: HALTING)
```

##### Claude's conclusion

Root cause (confirmed live, matches a well-documented recurring issue):

- `upgrade-test-app` entered `HALTING` at 02:13:42 when `zedmanager`/`domainmgr`'s `doActivate` hit `failed calling webhook "virtualmachinereplicaset-validator.kubevirt.io": ... dial tcp 10.43.89.122:443: connect: connection refused` — this happened right as the post-baseos-upgrade reboot cycled kubevirt's `virt-api` pod.
- Live inspection now (over an hour later) shows `virt-api` fully healthy (`1/1 Running`, restarted ~10m into boot but stable since), yet `kubectl get vmi,vm,vmirs -A` returns "No resources found" and `domainmgr`'s log shows only a `maybeRetryBoot(8ed047d7-...)` countdown ticking every ~15s with no further webhook/VMIRS-creation attempt since the single failure — the retry path never re-drives the actual create even though the backend recovered.
- `evetest broker status` shows the `farfalle` host isn't obviously overloaded (6% CPU, plenty of free memory/storage), so this looks like an application-level retry bug rather than infra contention for this particular failure.
- Per `live-ledger.md`, this is a known, recurring issue for this exact test: the identical "`HALTING` after webhook `connection refused` to `virt-api` right after the upgrade reboot, never recovering/re-driving VMIRS creation" signature was first recorded 2026-11-19 (run #26) and recurred again 2026-11-20 — tonight's failure is the same underlying domainmgr/kubevirt-webhook-retry bug recurring, not a new regression.
- No PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev2")
```

##### Claude's conclusion

###### Root cause

Live evidence confirms the same race-condition signature as the two prior `TestThreeNodesUpgrade` ledger entries: `kubectl get nodes` run independently against each of edge-dev1/edge-dev2/edge-dev3 shows each device sees only itself as `Ready control-plane` — they never formed a single 3-node k3s cluster. Each device's `/persist/kubelog/k3s-install.log` shows `First time for k3s install` / `Single node mode prepare config.yaml for <node>` within 4 seconds of each other (edge-dev2 02:33:22, edge-dev3 02:33:23, edge-dev1 02:33:26), confirming `cluster-init.sh`'s first-boot check lost the race against zedkube processing the `EdgeNodeClusterConfig` on all three nodes independently, each bootstrapping its own single-node k3s instead of joining a shared cluster — hence `evetest status`'s "Timed out waiting for cluster nodes to become ready" on edge-dev2. `evetest cluster info` corroborates this: each node reports the same `cluster_id` but lists only itself in its node set, and storage health is flapping (`SERVICE_STATUS_FAILED`/`HEALTHY`), consistent with each node trying to stand up its own full kubevirt/longhorn stack alone.

This does **not** share a root cause with the earlier investigation in this run (`TestEVEUpgradeKubevirtToKubevirt`'s post-upgrade `virt-api` webhook/HALTING stall) — that was a different test and mechanism (single-device app recovery vs. multi-node cluster bootstrap). The broker (`farfalle`) is not obviously overloaded (11% CPU, 83% memory assigned but not swapping heavily on this VM set), so this doesn't look like host-contention masquerading as the failure.

Per the ledger, this is a well-established **known, recurring issue** for this exact test: the identical "each node independently falls into k3s single-node bootstrap mode, losing the race against zedkube's `EdgeNodeClusterConfig`" signature was previously recorded for `TestThreeNodesUpgrade` on 2026-11-19 (run #26) and again later in this same ledger's history — tonight's failure is a recurrence of that same underlying `cluster-init.sh`/zedkube race, not a new regression.

## [2026-11-25 -- 0.0.0-17.0-stable-fb04a4ef (run #52)](https://github.com/lf-edge/eve/actions/runs/45522407840)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/52/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abec0>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204557, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x39de449ee830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x39de449dad20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

This is a confirmed, known, recurring issue — not a new bug.

**Root cause:** Live `evetest eve app-info passthrough-app` on the paused device shows the `passthrough-app` once `RUNNING` with `assignedAdapters:{...name:"ethernet1"...}` (the directly-assigned passthrough NIC) plus exactly 4 `network:{}` entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — the passthrough adapter never appears as a `network` entry, matching the test's observed `len:4` vs expected `5`. This is caused by `pkg/pillar/cmd/zedagent/handlemetrics.go`, where the `Network` list is built only from `aiStatus.GetAppInterfaceList()` (virtual VIFs, line 1219) while `IoAdapterList`/passthrough adapters (line 1190) only populate `AssignedAdapters`. Master has the fix in commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), which I confirmed via `git merge-base --is-ancestor` is **not** present on this `17.0-stable` branch. Per the ledger, this exact failure (and its sibling `TestNetworkAdapterPassthroughChange`) has been recurring every night since 2026-11-17 — it's a missing backport, not a new regression or flake.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abec0>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204557, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x39de449ee830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x39de449dad20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

This confirms the identical signature exactly: the app reaches `state:RUNNING` with `assignedAdapters:{name:"ethernet1"...}` correctly populated after the passthrough NIC is added, but `network:` stays permanently at a single `vif0` entry — `ethernet1` never gets added as a second `network` entry, which is exactly the `len:1`/"to have length 2" the test is stuck waiting on.

**Root cause:** This is the same missing-backport bug already investigated in this run for `TestNetworkAdapterPassthrough` (the len:4→5 variant): `pkg/pillar/cmd/zedagent/handlemetrics.go`'s `PublishAppInfoToZedCloud` builds `ZInfoApp.Network` only from `aiStatus.GetAppInterfaceList()` (virtual VIFs), never merging `IoAdapterList` passthrough adapters into the list. The fix exists on master as commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") but is not backported to `17.0-stable`. Per `live-ledger.md`, this exact `TestNetworkAdapterPassthroughChange` failure (len:1→2) has recurred on essentially every nightly run since 2026-11-17 alongside its sibling `TestNetworkAdapterPassthrough`, so this is a long-standing, known, unfixed backport gap rather than a new or distinct bug, and it shares its root cause with the other failure already investigated earlier in this run.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"3CY49UTD"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd13"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd2"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{device:"nbd3"}  storageList:{device:"nbd9"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd4"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd14"}  bootTime:{seconds:1795568909}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-fb04a4ef-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"62f65824-fc55-4eef-9389-996fd1275ae4"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-fb04a4ef-kvm-amd64 at 2026-11-25T01:07:47.920043684Z\n"  lastRebootTime:{seconds:1795568867  nanos:911189513}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795569077  nanos:881488536}  lastFailed:{seconds:1795569093  nanos:918946995}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795569093  nanos:918769982}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1f567c40-1ed2-4cf8-83d3-314d3ea11099"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795569077  nanos:881488536}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795568836  nanos:817194948}  lastFailed:{seconds:1795569108  nanos:986388711}  lastSucceeded:{seconds:1795568978  nanos:723192610}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795569111  nanos:328983660}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1f567c40-1ed2-4cf8-83d3-314d3ea11099"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795568836  nanos:817194948}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795569111  nanos:328983368}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795568942  nanos:407279697}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xe0{=?\xbd*\xef:%T\xc2_S\x85d\xef\x16\xe7\n\x08\xe0\xb7\xf1\xe8\r\xcf`C\xc1\xee\xe4\xcf"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This confirms the exact same signature documented repeatedly in the ledger. The new cycle-1 DPC (TimePriority `01:11:17`, `PNAC.Enabled:false`, the disable/pre-auth-VLAN step) has never succeeded (`LastSucceeded: 0001-01-01`) because it can't reach `adam.evetest` from the pre-auth VLAN IP `172.20.20.123`. `dpcmanager` is therefore stuck at `CurrentIndex:1` on the stale prior DPC (TimePriority `01:07:16`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed as part of the disable cycle. `ip addr show eth0` confirms the port is still live at `172.20.10.123/24`, the authenticated VLAN — it never moved to pre-auth.

**Root cause:** This is the identical PNAC-disable/DPC-fallback oscillation documented extensively in the ledger: step 1 of the test removes the SCEP-enrolled certificate and disables PNAC, producing a new DPC that moves the port to the pre-auth VLAN, but that new DPC can never validate because the controller is unreachable from the pre-auth VLAN — so `dpcmanager` falls back to the previous DPC, which is now broken too (its SCEP cert enrollment reference is gone). Neither DPC is ever simultaneously valid, so the test's 3-way condition (cert removed + PNAC disabled + pre-auth VLAN) never holds, timing out at 300s. This is a known, long-standing, unresolved issue first identified 2026-11-17 (then on `TestPNACWithProxy`) and recurring on `TestPNACWithoutProxy`/`TestPNACWithProxy` in essentially every nightly run since (11-17, 18, 19, 20, 21, 22, 23, and now 11-25) — tonight is a continuation of the same bug, not a new regression. No PR diff was provided for this investigation, so no relatedness verdict applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"PLZXF2TK"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd6"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd7"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd10"}  storageList:{device:"nbd15"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd5"}  bootTime:{seconds:1795571199}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-fb04a4ef-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"374aa689-e6d3-4cc3-b6bf-a4ec24993ec2"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-fb04a4ef-kvm-amd64 at 2026-11-25T01:45:57.650067894Z\n"  lastRebootTime:{seconds:1795571157  nanos:648106829}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795571335  nanos:375360215}  lastFailed:{seconds:1795571351  nanos:624576252}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795571351  nanos:624484628}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"04aa8e21-4ff6-4345-93db-4f16015f3bd9"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795571335  nanos:375360215}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795571127  nanos:833507819}  lastFailed:{seconds:1795571366  nanos:675501448}  lastSucceeded:{seconds:1795571255  nanos:84486613}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795571369  nanos:43837567}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"04aa8e21-4ff6-4345-93db-4f16015f3bd9"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795571127  nanos:833507819}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795571369  nanos:43837132}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795571233  nanos:239131240}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xe0{=?\xbd*\xef:%T\xc2_S\x85d\xef\x16\xe7\n\x08\xe0\xb7\xf1\xe8\r\xcf`C\xc1\xee\xe4\xcf"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Confirmed: this is the identical, extensively-documented known issue, going back to 2026-11-17.

**Root cause:** Live evidence (device info blob + `ip -4 addr show eth0` confirming `172.20.10.123/24`, the authenticated VLAN) matches the identical PNAC-disable/DPC-fallback oscillation already investigated earlier in this same suite run for `TestPNACWithoutProxy`: the device info shows two DPC entries — a new cycle-1 entry (`TimePriority 01:48:55`, `PNAC enabled:true` already flipped off in the config source for the pending disable step, `LastSucceeded` never set) that can't validate because it can't reach `adam.evetest` from the pre-auth VLAN IP `172.20.20.123` ("context deadline exceeded"), so `dpcmanager` stays on the stale prior DPC (`CurrentIndex:1`, `TimePriority 01:52:15`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed as part of the disable cycle. Neither DPC is ever simultaneously valid, so the test's 3-way `Eventually` condition (cert removed + PNAC disabled + pre-auth VLAN) never holds, timing out at 300s — this is the exact same mechanism as the `TestPNACWithoutProxy` failure already diagnosed earlier in this run. Per `live-ledger.md`, this is a long-standing, unresolved, known/recurring issue affecting both `TestPNACWithProxy` and `TestPNACWithoutProxy` on nearly every nightly run from 2026-11-17 through 2026-11-23 (and the already-logged 11-25 occurrence of `TestPNACWithoutProxy` in this same run) — tonight's `TestPNACWithProxy` failure is a continuation of that same bug, not a new regression. No PR diff was provided for this investigation, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

**Root cause: known, recurring `zedkube`/`zedmanager` failover-detection deadlock — not a new issue.**

Live evidence on edge-dev2 (the surviving node hosting app `failover-purge-app`, UUID `1b3a49c0-2619-4659-b612-dd0d21ff9e75`) confirms `kubectl get vmirs,vmi,pods -n eve-kube-app` returns zero objects, and `zedbox` logs are still looping at the pause point (through 04:36:25, well past the 900s timeout): `zedkube.checkAppsStatus` repeatedly reports `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` logs `onTheDevice false` continuously, and `publishAppInstanceStatus` stays permanently `suppressed: IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`. This means zedmanager never hands a new-generation domain config to domainmgr, so no VMIRS is ever (re)created — exactly matching the `expected exactly one VMIRS for the app, found []` assertion.

This is the "zero VMIRS found" variant of the same `zedkube`/`zedmanager` pod-name-matching deadlock documented extensively in `live-ledger.md` for this exact test (`TestNodeClusterResilienceSuite/TestVMAppPurgeDuringFailover`), first seen 2026-11-19 (run #26) and recurring on nearly every nightly run since (2026-11-20, 2026-11-21, 2026-11-22, and again here), alongside a related "stale generation-0 survives" variant of the same bug dating back to 2026-11-15. Tonight's occurrence is simply the latest instance of this same long-standing, unfixed issue — not a new bug, and it does not share a root cause with other suites in this run (the `TestDNIDandBackupDNID`/`TestVMIRSStrandedReplicasRecovery` artifact dirs are separate tests in the same suite). No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 307.932s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: 
Unexpected error:
    <*fmt.wrapError | 0x35fd8e79ab20>: 
    unable to reach app "79932bfa-bde1-4a13-8531-ab6035e39ab6" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"79932bfa-bde1-4a13-8531-ab6035e39ab6\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x35fd8eb3beb0>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

I have sufficient live confirmation. No PR diff was given here, so no RELATED line is needed.

**Root cause:** Live `zedbox` logs on `edge-dev` show the device reboot completed at 02:17:44, after which `zedmanager` immediately hit `checkLowPriorityApps: failed to load active app instance UUIDs: open /persist/vault/active-app-instance-config/: no such file or directory` (first at 02:18:00, repeating every 5s), causing it to mark the sole app `vtpm-identity` (`79932bfa-...`) as low-priority even though it's the only app. Since the gating condition can never be satisfied with only itself in the map, the app stays inactive until the hardcoded `waitForAppsToStartTimeout = 5*time.Minute` fallback in `pkg/pillar/cmd/zedmanager/zedmanager.go` expires, with `doActivateTail` only completing at 02:23:18 — about 5m34s after reboot, well past the test's ~5-minute `Eventually` budget, so SSH to `172.20.20.123:2222` genuinely had nothing listening the whole time.

This is the identical `checkLowPriorityApps`/`waitForAppsToStartTimeout` deadlock documented in `live-ledger.md` for this exact test, now observed for at least a 5th consecutive occurrence (previously 2026-11-18, 2026-11-20, 2026-11-23, and one earlier dated entry) — a known, long-standing, unresolved `zedmanager` bug, not a new issue, and it doesn't share a root cause with any other failure in tonight's run.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000371139s (excluding download) waiting for app "3cd4243e-f6ba-4e91-bcbc-89ac7f689c89" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirms no `"context"` import in any of the three downloader files — matching the ledger's prior finding exactly. This is the identical, unfixed bug.

**Root cause:** `acl-app-1`'s content tree (`dfd88fc7-ab70-4e0f-8230-956bc0dea0b9`, image `lfedge/evetest-ubuntu-ctr:1.0`) is permanently wedged in `State:101` (RESOLVING_TAG) with empty `ContentSha256` and no error — `/run/downloader/ResolveStatus/` has zero entries for it, meaning the resolver goroutine never even published a status (consistent with hanging inside its first `remote.Get`/tag-resolve HTTP call). Meanwhile the sibling `acl-app-2-image` content tree for the same test, using the same image (but a digest-pinned reference, not a tag), resolved and fully downloaded without issue (`State:108`, 100% progress) — showing the hang is specific to the tag-resolution path, not the registry or network. `zedbox` is alive and not watchdog-tripped, confirming a wedged goroutine rather than a crash, and `pkg/pillar/cmd/downloader/resolveconfig.go`, `resolveimg.go`, and `syncop.go` still have no `"context"` import on this branch, so the OCI tag-resolve HTTP call has no deadline/timeout. This is the exact, extensively documented recurring issue in the ledger — the same `RESOLVING_TAG` wedge with no `ResolveStatus` and no `context` import — first identified 2026-11-15 (run #19) and recurring repeatedly since (2026-11-17, 2026-11-23 run #42 against `acl-app-1`/`flowlog-test-app` specifically, and others), making tonight's occurrence at least the 5th instance of this known, unfixed bug. No PR diff was provided for this investigation, so no relatedness verdict applies.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.00015683s (excluding download) waiting for app "899a2873-52c8-4454-82ef-e984e4b2580f" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `upgrade-test-app`'s volume is wedged in `CREATING_VOLUME` (`VolumeStatus.State:109/PrepareDone, SubState:2`, no `Error` set) — volumemgr logged `CtrRemoveSnapshot` (no-op) then `UnpackClientImage` at 01:25:56 and that is the last log line for this volume, ~10 minutes ago. Live inspection shows this isn't a dead hang but a pathologically slow one: `ctr snapshot ls` shows an `extract-24744336-9u5i` snapshot still `Active` (mid-extraction) rather than committed, and `/proc/<containerd-pid>/task/*/stack` repeatedly catches a worker thread (TID 5433, state `D`) blocked in `ext4_create → jbd2_journal_stop → jbd2_log_wait_commit` on the `vda9` (`/persist`) ext4 filesystem. `vmstat` confirms sustained ~30% iowait on an otherwise idle 4-CPU/8GB VM with 6.8GB free RAM, and `/proc/diskstats` shows `vda9` writes/write-time ticking up very slowly — real but extremely slow I/O, enough that unpacking a mere 54MB image blew through the test's 10-minute timeout.

This is the same signature (same test, same `CREATING_VOLUME`/`UnpackClientImage`-then-silence pattern) already recorded in the ledger for **2026-11-23 (run #42, first occurrence)** and again **2026-11-24**, so this is now the **3rd consecutive night** of this exact recurring failure. It happens entirely during the app's first volume creation on a freshly-installed device, before any base-image upgrade/reboot step, so it's unrelated to the upgrade machinery itself — the slow/stalled persist-disk I/O during containerd unpack is the proximate cause each night, pointing at underlying host storage contention rather than a pillar code defect.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.020562851s (excluding download) waiting for app "855f0011-05c6-4fac-978e-588d2becb5eb" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: HALTING)
```

##### Claude's conclusion

###### Root cause

This is the exact same recurring failure recorded in the ledger for `TestEVEUpgradeKubevirtToKubevirt`. Live evidence: `domainmgr` logs show `doActivate` for `upgrade-test-app` (855f0011…) hit `failed calling webhook "virtualmachinereplicaset-validator.kubevirt.io": ... dial tcp 10.43.181.182:443: connect: connection refused` at 02:46:14, driving the app into `HALTING` — this coincides with the post-baseos-upgrade reboot, during which `virt-api`'s pod sandbox was recreated (`kubectl describe pod` shows `SandboxChanged` 11m ago, new container `Started` ~8m43s ago). `kubectl get vmi,vm,vmirs -A` returns "No resources found" and `virt-api` is now `1/1 Ready: True` (healthy again, has been for ~8 minutes), yet `domainmgr`'s log shows only a `maybeRetryBoot(...) N remaining` countdown ticking down every ~15-30s with **no further `handleCreate`/`doActivate`/webhook-call attempt** since the single failure at 02:46:14 — i.e. the retry path is counting down a timer but never re-driving the actual VMIRS/VMI creation even though the webhook backend recovered minutes ago.

This matches the known/recurring issue already in the ledger for this exact test, first seen 2026-11-19 (where the app eventually self-recovered ~2min past timeout) and reproduced again 2026-11-22 and in a later run that night, both times with the identical "virt-api webhook connection refused right after post-upgrade reboot, no VMI/VM/VMIRS ever created" signature and the same conclusion that whatever retry logic exists isn't re-driving creation after the webhook becomes reachable again. Tonight's occurrence is a further instance of that same bug, now not yet recovered even ~9 minutes past the error (consistent with last night's "worse/stalled recovery" note). It does not share a root cause with this run's `TestEVEUpgradeKVMtoKVM` failure (that was an unrelated containerd/ext4 I/O-stall issue on the KVM hypervisor with no kubevirt involvement).
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev3")
```

##### Claude's conclusion

This matches exactly the overloaded single-node k3s symptom seen before (cdi crash-looping, longhorn pods stuck in ContainerCreating). I have enough evidence to conclude.

###### Root cause

**Root cause:** All three `TestThreeNodesUpgrade` nodes independently fell into k3s single-node bootstrap mode instead of joining as a single cluster. Live evidence: `k3s-install.log` on all three devices shows `First time for k3s install` / `Single node mode prepare config.yaml for <node>` within 2 seconds of each other (edge-dev1 03:04:18, edge-dev2 03:04:18, edge-dev3 03:04:20), and `kubectl get nodes` on each device independently shows only itself as `Ready control-plane` rather than a shared 3-node cluster — the exact same `cluster-init.sh` first-boot race against zedkube's `EdgeNodeClusterConfig` processing documented before. Each node then tries to run its own full kubevirt+longhorn+CDI stack alone, overloading the VM: `edge-dev3` currently shows `cdi-deployment` crash-looping (`Error`, 1 restart) and Longhorn's `engine-image`/`instance-manager`/`longhorn-driver-deployer` pods stuck in `ContainerCreating`/`Terminating`/`PodInitializing` for 7–10 minutes — consistent with the "storage health flips to `SERVICE_STATUS_FAILED`" pattern reported by `evetest cluster info`, which is why the test times out waiting for cluster-node readiness.

This does not share a root cause with the two failures already recorded earlier in this run's `live-investigation.md` (`TestEVEUpgradeKVMtoKVM`'s containerd/ext4 I/O stall and `TestEVEUpgradeKubevirtToKubevirt`'s post-reboot virt-api webhook stall) — this is a pre-upgrade cluster-bootstrap race, unrelated to either. Per the ledger, this is a well-known, recurring issue: the identical "all/some nodes independently enter single-node mode" signature with the identical failure-message format (`Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "...")`) was first recorded 2026-11-15 (affecting only edge-dev3) and recurred 2026-11-19 (all three nodes, run #26) — tonight's occurrence, again hitting all three nodes, is a further instance of this same long-standing `cluster-init.sh`/zedkube race, not a new bug.

## [2026-11-24 -- 0.0.0-17.0-stable-c6776e7c (run #47)](https://github.com/lf-edge/eve/actions/runs/45301628482)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/47/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x11bc4193c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x11bc4193a780>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

Confirms the ledger's prior root-cause analysis exactly: `Network` entries come solely from `aiStatus.GetAppInterfaceList()` (virtual VIFs), while `IoAdapterList` (passthrough adapters) only populates `AssignedAdapters`, never `Network`.

###### Root cause

**Known, recurring issue — missing backport, first identified 2026-11-17, recurring every night since (including sibling test `TestNetworkAdapterPassthroughChange`).** The test's final assertion expects the app's `Network` list to include the directly-assigned passthrough adapter `ethernet1` alongside the four virtual NICs (5 entries). Live `evetest eve app-info` on the paused device confirms exactly 4 `network` entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — `ethernet1` appears only in `assignedAdapters`, never in `Network`. This matches `pkg/pillar/cmd/zedagent/handlemetrics.go::PublishAppInfoToZedCloud` (verified at `pkg/pillar/cmd/zedagent/handlemetrics.go:1180-1232`): the `IoAdapterList` loop (passthrough adapters) only builds `AssignedAdapters`, while the separate `Network` loop is built purely from `aiStatus.GetAppInterfaceList()` (virtual VIFs). Per the ledger, master has commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") adding an `orderedAppNetworkEntries` helper that merges both — confirmed absent here (`grep` for `orderedAppNetworkEntries` found nothing on this branch) — so this `17.0-stable` branch's restored evetest test carries an expectation the feature backport never brought along. Not a flake, not related to any PR diff (none was provided), and shares its root cause with `TestNetworkAdapterPassthroughChange` in this same run.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x11bc4193c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x11bc4193a780>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Both this test and the ledger confirm the same known issue, so I have enough to conclude.

**Root cause:** Same bug as the sibling `TestNetworkAdapterPassthrough` failure already analyzed in this run. The test adds a passthrough adapter to app `passthrough-app`, restarts it, and confirms (via SSH into the guest) that the passthrough NIC (`eth1`, IP `172.20.21.42`) is fully up and functional inside the VM — but `evetest` polling for 180s shows `app info reports 1 network entries` forever, always just `vif0`, never gaining a second entry for the passthrough adapter. This is the identical gap documented in `pkg/pillar/cmd/zedagent/handlemetrics.go::PublishAppInfoToZedCloud`: the `Network` list is built solely from `aiStatus.GetAppInterfaceList()` (virtual VIFs), while `IoAdapterList`/passthrough adapters only populate `AssignedAdapters`, never `Network`. Per the earlier investigation, master carries a fix (`979ea453c`, adding `orderedAppNetworkEntries`) that hasn't been backported to `17.0-stable`.

This is a known, recurring issue — first identified 2026-11-17 per the ledger, and recurring every night since, including both `TestNetworkAdapterPassthrough` and `TestNetworkAdapterPassthroughChange` in tonight's run. It's the same root cause as the other failure already investigated in this run, not a new or distinct problem.

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: failed waiting for VM 113 creation: task failed on Proxmox: unable to create VM 113 - cannot import from 'local:import/ev-161-sdn-cea3afe3-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002CB49D:8526397A:6B050674:qmcreate:113:root@pam:)
```

##### Claude's conclusion

Confirms: no EVE/SDN device was ever created — the failure happened entirely at Proxmox VM-provisioning time on the `farfalle` host, before any pillar/zedbox code ran. This test only needed to create the SDN VM (VM 113) for an `edge-dev` setup, and `qmcreate:113`'s qcow2 import timed out waiting on the same `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` ZFS storage lock seen repeatedly in prior incidents.

This is the identical, already well-documented `farfalle` host-side storage-lock contention pattern: the ledger shows this exact lock file/error text recurring on 2026-11-17 (`TestPcibackErrorSuite/TestReportWarningsOnly`, EVE-device VM), 2026-11-20 (`TestThreeNodesUpgrade`, twice), and 2026-11-22 (`TestEVEUpgradeKubevirtToKubevirt`), each time when concurrent `qmcreate` disk-image imports contend for the host's ZFS pool lock. Tonight's instance is the same root cause applied to the SDN VM import rather than an EVE device VM — a new specific variant (SDN VM vs. EVE device VM) of a recurring, known issue, now occurring for at least the 5th time since 2026-11-17. This is a Proxmox host infrastructure problem, not an EVE/pillar code defect, and is unrelated to `TestPurgeNeverActivatedApp`'s own test logic — the test never got far enough to exercise it.
#### TestVNC

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 107 creation: task failed on Proxmox: unable to create VM 107 - cannot import from 'local:import/ev-162-eve-cea3afe3-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002CBA56:8526685E:6B0506EC:qmcreate:107:root@pam:)
```

##### Claude's conclusion

Confirmed: no EVE device or SDN was ever created for this test, consistent with the failure happening entirely at Proxmox VM-provisioning time (`qmcreate:107` timing out waiting for the `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` ZFS lock on the `farfalle` host), before any pillar/zedbox code ran.

**Root cause:** This is a Proxmox host-side storage-lock contention failure on `farfalle`, not an EVE/pillar defect — VM 107's qcow2 import for `edge-dev` timed out acquiring the ZFS pool lock, identical in mechanism to the earlier failure in this same run (`TestPurgeNeverActivatedApp`, VM 113, same lock file), just hitting a different VM number. This is the same recurring issue documented extensively in the ledger: identical lock-contention errors on `farfalle` were seen on 2026-11-17, 2026-11-20 (twice), 2026-11-22, and already once earlier tonight — this is now at least the 6th occurrence of this exact `pve-storage-farfalle-pve-zfs-pool` lock-timeout pattern since 2026-11-17, strongly suggesting a chronic capacity/concurrency problem on the `farfalle` Proxmox host rather than an EVE code issue.
#### TestAppInstanceMetadata

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 107 creation: task failed on Proxmox: unable to create VM 107 - cannot import from 'local:import/ev-163-eve-cea3afe3-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002CBCC8:8526885B:6B05073E:qmcreate:107:root@pam:)
```

##### Claude's conclusion

This confirms no EVE device or SDN was ever created — teardown already ran, consistent with the failure occurring purely at Proxmox VM-provisioning time, before any device/pillar code executed.

**Root cause:** This is a Proxmox host-side storage-lock contention failure on `farfalle`, not an EVE/pillar defect — VM 107's qcow2 import for `edge-dev` timed out acquiring the `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` lock during `qmcreate:107`. Live checks confirm no EVE device (`"no EVE devices are currently onboarded"`) or SDN state exists, matching a provisioning failure that occurred before any device booted. This shares the exact same root cause as both earlier failures already investigated in this run (`TestPurgeNeverActivatedApp`, VM 113 SDN import; `TestVNC`, VM 107 EVE import — same VM number, same lock) — this is now the third occurrence of this identical lock-contention error tonight alone. Per the ledger, this is a well-established, chronic recurring issue on the `farfalle` host, first seen 2026-11-17 and repeating on 2026-11-20 (twice), 2026-11-22, and twice already earlier tonight — now at least the 7th occurrence since 2026-11-17, strongly indicating a persistent Proxmox host capacity/concurrency problem rather than any EVE code issue.
#### TestAppRestart

##### Failure

```

Timed out after 183.908s.
The function passed to Eventually failed at /evetest/tests/apps/restart_test.go:175 with:
Unexpected error:
    <*fmt.wrapError | 0x1592b603b440>: 
    unable to reach app "cd7d7b3c-9ca6-41bf-9443-80e51edb5763" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"cd7d7b3c-9ca6-41bf-9443-80e51edb5763\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x1592b5862eb0>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live evidence on `edge-dev` shows severe storage I/O contention, not a reachability/network code bug. `vmstat` shows ~50% iowait with near-zero CPU usage; `ps` shows the jbd2 journal-commit thread and other processes stuck in uninterruptible `D` state (`blk_wait_io`, `jbd2_journal_commit_transaction`); and `/sys/block/vda/stat` shows cumulative write-I/O queue time (~144 minutes) vastly exceeding the VM's own uptime (~35 minutes) — i.e. writes are queuing far longer than they should. This storage stall directly explains the symptom: `dnsmasq-dhcp` logs for this app's DHCP handshake (which involves disk-backed lease-file writes) show individual DHCPACK option lines that normally emit within microseconds instead spread out over seconds to minutes (e.g. a ~2m18s gap between DHCPOFFER and the rest of the ACK on the failing 2nd restart), consistent with disk-write stalls delaying the control-plane work needed to bring up the app's network path, which in turn explains the flapping "no route to host" / "i/o timeout" errors reaching `172.20.20.123:2222`. The first restart iteration in this same run exhibited the identical delayed-DHCP pattern but happened to complete just under the test's 183s budget; the second iteration simply stalled long enough to exceed it.

This is the same class of issue already documented three times earlier in this run's `live-investigation.md` (Proxmox `farfalle` host ZFS storage-lock contention during VM creation for `TestPurgeNeverActivatedApp`, `TestVNC`, `TestAppInstanceMetadata`) — but manifesting as runtime disk-I/O slowness inside an already-running VM rather than a `qmcreate` lock timeout. It plausibly shares the same underlying `farfalle` host storage-contention root cause, now affecting a 4th test in this run via a different symptom. This specific failure/error signature for `TestAppRestart` does not appear in `live-ledger.md`, so it is not yet a previously-recorded recurring issue for this test, though it fits the broader recurring `farfalle` storage-contention theme.
#### TestAppTeardownWithRemovedAdapter

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 105 creation: task failed on Proxmox: unable to create VM 105 - cannot import from 'local:import/ev-182-eve-cea3afe3-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002D2113:852A515F:6B0510EF:qmcreate:105:root@pam:)
```

##### Claude's conclusion

Confirmed live: `evetest eve info` reports no EVE devices onboarded — VM 105's `qmcreate` for `edge-dev` never completed, so no pillar/zedbox code ever ran before this failure.

**Root cause:** This is a Proxmox host-side storage-lock timeout on `farfalle`, not an EVE/pillar defect — `qmcreate:105`'s qcow2 import for `edge-dev` failed waiting on `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool`, confirmed live by `evetest eve info` showing no onboarded device. This does not share a root cause with the earlier `TestPurgeNeverActivatedApp`/`TestVNC` failures already investigated in this run (those were different symptoms, including the same lock on the SDN VM import rather than the EVE device VM). Per the ledger, this is the identical, well-known recurring issue: the exact lock file and error text have appeared repeatedly — 2026-11-17 (`TestPcibackErrorSuite`), 2026-11-20 (`TestThreeNodesUpgrade`), 2026-11-22 (`TestEVEUpgradeKubevirtToKubevirt`), and already once earlier tonight (`TestPurgeNeverActivatedApp`'s SDN VM import) — all the same class of concurrent `qmcreate`/ZFS-pool-lock contention on the `farfalle` Proxmox host. This is purely infrastructure contention, unrelated to `TestAppTeardownWithRemovedAdapter`'s own test logic.
#### TestHaltAfterImmediateDeactivate

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 105 creation: task failed on Proxmox: unable to create VM 105 - cannot import from 'local:import/ev-183-eve-cea3afe3-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:002D240F:852A6F7B:6B05113C:qmcreate:105:root@pam:)
```

##### Claude's conclusion

This failure matches the exact same pattern already documented five times in this run and recurring since 2026-11-17 in the ledger. No further live investigation needed given this is clearly the identical signature.

**Root cause:** The failure message for `TestHaltAfterImmediateDeactivate` — `qmcreate:105 ... can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout` — is the identical Proxmox host-side ZFS storage-lock contention error already investigated for every prior failure in this same run (`TestPurgeNeverActivatedApp` VM 113, `TestVNC` VM 107, `TestAppInstanceMetadata` VM 107, `TestAppTeardownWithRemovedAdapter` VM 105), all concluding this happens entirely at VM-provisioning time before any EVE/pillar code runs, and is a Proxmox `farfalle` host infrastructure issue rather than an EVE code defect. This is a well-known, chronic, recurring issue per the ledger: the identical lock file and error text first appeared 2026-11-17 and has recurred on 2026-11-20 (twice), 2026-11-22, and five times already tonight — this is at least the 8th–9th occurrence since 2026-11-17, strongly indicating persistent concurrency/capacity contention on the `farfalle` Proxmox host rather than any EVE/pillar bug. This failure shares the same root cause as the other failures already recorded in this run's `live-investigation.md`.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"4UGU7YRP"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd14"}  storageList:{device:"nbd10"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd5"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd11"}  storageList:{device:"nbd3"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd1"}  storageList:{device:"nbd0"}  storageList:{device:"nbd8"}  storageList:{device:"nbd9"}  storageList:{device:"nbd4"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/certs"}  bootTime:{seconds:1795488248}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-c6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"9ef05cac-3493-4303-b992-ae9f15a6576d"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-c6776e7c-kvm-amd64 at 2026-11-24T02:43:26.037446874Z\n"  lastRebootTime:{seconds:1795488206  nanos:26325292}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795488335  nanos:347924103}  lastFailed:{seconds:1795488358  nanos:940544092}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795488358  nanos:940323964}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"cee9253f-5833-4338-be63-9dc66ed2ae20"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795488335  nanos:347924103}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795488176  nanos:675141352}  lastFailed:{seconds:1795488373  nanos:995837651}  lastSucceeded:{seconds:1795488298  nanos:313774566}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795488376  nanos:306879879}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"cee9253f-5833-4338-be63-9dc66ed2ae20"  mtu:1500  config_source:{submitted_at:{seconds:1795488176  nanos:675141352}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795488376  nanos:306879734}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795488271  nanos:256179683}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xcd\x1f0\xb9\xc2\x16\xad\x8fp![E\x1bo})\x17l\xfc;\xf9\xb4wsh@ӥ\x84=\xf8\xe3"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This confirms an identical pattern to yesterday's failure: the live device is stuck with `CurrentIndex:1`, the stale pre-cycle DPC (PNAC enabled, `CertEnrollmentProfileName:"new-scep-profile"`), still failing with the certificate-enrollment error, while the newer cycle-1 DPC entry (PNAC disabled, the pre-auth-VLAN step) has never succeeded, failing with the same "context deadline exceeded" connecting to the controller from `172.20.20.123`. `eth0` is still live on `172.20.10.123` (the authenticated VLAN), confirming the port never moved to pre-auth.

**Root cause:** This is the identical, already-documented PNAC-disable/DPC-fallback oscillation from the ledger entry dated 2026-11-23 (and present in that run's other suite too — unrelated to it, but same class of controller-reachability failure affecting PNAC transitions): `dpcmanager` can't validate the new "PNAC disabled, pre-auth VLAN" DPC because it can't reach `adam.evetest` from the pre-auth VLAN IP, so it falls back to the previous DPC, which itself is now broken because the enrolled SCEP certificate was already deleted as part of the disable cycle. The result is neither DPC is viable, and the port/cert-removal/PNAC-disabled 3-way condition the test waits on is never simultaneously satisfied. This is a known, recurring issue — the exact same `TestPNACWithoutProxy` failure with the same signature (same two DPC entries, same errors, same stuck `eth0` at `172.20.10.123`) occurred in the prior night's run (2026-11-23), so tonight is at least the 2nd consecutive occurrence.

No PR diff was provided for this investigation, so no relatedness judgment applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"58YW9YZ0"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd1"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd12"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd14"}  storageList:{device:"nbd11"}  storageList:{device:"nbd6"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd2"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd9"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{device:"nbd8"}  storageList:{device:"nbd10"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/containerd-system-root"}  bootTime:{seconds:1795490442}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-c6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"9afe84cd-6ffc-41e8-bf79-5f565e5df36b"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-c6776e7c-kvm-amd64 at 2026-11-24T03:20:01.716152232Z\n"  lastRebootTime:{seconds:1795490401  nanos:712515492}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795490581  nanos:644564077}  lastFailed:{seconds:1795490598  nanos:673760053}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795490598  nanos:673659579}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"9e748b4f-0932-4ade-811a-f02d7e00f98b"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795490581  nanos:644564077}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795490369  nanos:623412780}  lastFailed:{seconds:1795490613  nanos:730971041}  lastSucceeded:{seconds:1795490496  nanos:125400316}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795490616  nanos:90690251}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"9e748b4f-0932-4ade-811a-f02d7e00f98b"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795490369  nanos:623412780}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795490616  nanos:90690042}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795490464  nanos:598494210}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xcd\x1f0\xb9\xc2\x16\xad\x8fp![E\x1bo})\x17l\xfc;\xf9\xb4wsh@ӥ\x84=\xf8\xe3"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Confirmed: identical signature to the already-documented recurring issue.

Root cause: Live evidence is a match for the exact same PNAC-disable/DPC-fallback oscillation already analyzed in this run for `TestPNACWithoutProxy` and documented repeatedly in the ledger. The DPC list on the paused device shows the new cycle-1 entry (`TimePriority 03:23:01`, `PNAC.Enabled:false`, the disable/pre-auth-VLAN step) with `LastSucceeded: 0001-01-01` — it can never validate because it can't reach `adam.evetest` from the pre-auth VLAN (`src IP 172.20.20.123`, "context deadline exceeded"). `dpcmanager` is therefore stuck at `CurrentIndex:1` on the stale prior DPC (`TimePriority 03:19:29`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed as part of the disable cycle. `ip addr show eth0` confirms the port is still live at `172.20.10.123/24`, the authenticated VLAN — it never moved to pre-auth — so the test's 3-way condition (cert removed + PNAC disabled + pre-auth VLAN) never holds and times out at 300s.

This shares the identical root cause with the `TestPNACWithoutProxy` failure already investigated earlier in this same suite run (`live-investigation.md`), just the `WithProxy` variant. Per `live-ledger.md`, this is a long-standing, unresolved, known/recurring issue affecting both `TestPNACWithProxy` and `TestPNACWithoutProxy` on nearly every nightly run from 2026-11-17 through 2026-11-23 — tonight is a continuation of the same bug, not a new regression.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 5m0.000172635s (excluding download) waiting for app "b7e13eb2-69f5-4209-a59f-2231ad08e742" (lps-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

###### Root cause

Live inspection (`evetest eve app-info lps-app`) shows `lps-app` actually did reach `RUNNING` (`bootTime:02:01:11`, DHCP lease confirmed at `02:01:34`) — it just got there about 30–50s *after* the test's 5-minute timeout fired at `02:00:41`. Logs explain the extra latency: shortly after deployment started, content-tree resolution hit `"No IP management port addresses with cost <= 0"` and went into a 60s `RESOLVING_TAG` retry wait, and the subsequent image pull repeatedly hit `unexpected status code 500 Internal Server Error` from the local registry (`192.168.170.2:5000`) on manifest fetches for both `evetest-ubuntu-ctr` and `evetest-lps` images, falling back to blob-based ingestion each time. Those compounding delays (mgmt-port-not-ready retry + repeated registry 500s before falling back to blobs) ate most of the 5-minute budget, so the subsequent `CREATING_VOLUME`→`INSTALLED`→`BOOTING`→`RUNNING` activation sequence (which itself proceeded normally, with no domainmgr/qemu errors) finished just past the deadline.

This does not match the ledger's only prior `TestLPSSuite` entry (`TestAppLocalInfo`, a post-reboot containerd/snapshot desync leaving the app stuck in `CREATING_VOLUME`) — that failure mode isn't present here (snapshot creation succeeded, domain booted fine). A ledger search for "No IP management port" / "500 Internal Server Error" found no prior hits, so this is a new, not-previously-recorded failure mode (a marginal timing/flake from registry 500s + mgmt-port retry delay) rather than a known recurring issue. No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000212018s (excluding download) waiting for app "53273670-ece4-46f4-9532-58795f001d1f" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `flowlog-test-app`'s content tree (`23086266-c8f1-48b0-92d7-3751fccca00b`, image `lfedge/evetest-ubuntu-ctr:1.0`) is wedged in `State:101` (RESOLVING_TAG) with an empty `ContentSha256` and no recorded `Error`/`ErrorTime`, and `/run/downloader/ResolveStatus/` on the device has no entry for it at all — the resolver goroutine never even published a status, consistent with it being stuck on its first `remote.Get`/tag-resolve HTTP call rather than having hit and recorded a retryable failure. `zedbox` (pid 2875) is alive and not watchdog-tripped, confirming this is a hang, not a crash. `pkg/pillar/cmd/downloader/resolveconfig.go` (where `resolveTagsToHash` lives) and `syncop.go` still have no `"context"` import, so the OCI tag-resolve path has no deadline on the underlying registry call — unchanged from prior investigations.

This is a known, recurring issue: the ledger records the identical `TestLocalNetworkInstanceSuite/TestFlowLog` signature (RESOLVING_TAG, 5-minute timeout, no ResolveStatus, same missing-`context` resolver code) on 2026-11-15 (run #19), 2026-11-17 (run #22), and again 2026-11-23 (run #42) — tonight is at least the 4th occurrence. No PR diff was provided for this investigation, so no relatedness judgment applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms the exact same deadlock loop, still live right now on edge-dev2, matching the ledger's documented recurring pattern precisely.

###### Root cause

This is the identical `zedkube`/`zedmanager` failover-detection deadlock documented repeatedly in the ledger. Live evidence confirms it directly: `kubectl get vmirs,vmi,pods -n eve-kube-app` on both edge-dev2 and edge-dev3 returns zero objects for `failover-purge-app` (UUID `195c5c94-bdf3-423f-af69-e9165f42411d`), and `zedbox` logs on edge-dev2 (where the harness reports the app failed over at 04:00:41) show the same loop still running at ~04:17: `zedkube.checkAppsStatus` repeating `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` continuously logging `onTheDevice false`, and `publishAppInstanceStatus` permanently `suppressed: IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`. Because of this, no new-generation domain config is ever handed to `domainmgr`, so no VMIRS is ever created and the 900s `Eventually` times out finding none.

Per `live-ledger.md`, this is a known, recurring, unresolved issue: this exact "zero VMIRS found" variant was first seen 2026-11-19 (run #26) and has recurred on 2026-11-20, 2026-11-21, and 2026-11-22, alongside a related "stale generation-0 survives" variant of the same underlying pod-name-matching deadlock (first documented 2026-11-15, recurring 2026-11-17, 11-18, 11-22, and 11-23). Tonight's failure is simply the latest occurrence of this same long-standing, unfixed chain — not a new bug.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 306.944s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: 
Unexpected error:
    <*fmt.wrapError | 0xebd10ca77a0>: 
    unable to reach app "9f0b89eb-77f7-4217-b80d-0da492ba796c" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"9f0b89eb-77f7-4217-b80d-0da492ba796c\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0xebd0f95f570>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live evidence on the paused device confirms the same known deadlock documented in the ledger. After device reboot completed at 01:58:09–01:58:12, zedmanager's `checkLowPriorityApps` ran before `/persist/vault/active-app-instance-config/` existed (`01:58:06.144`/`01:58:11.978`: `"failed to load active app instance UUIDs: open /persist/vault/active-app-instance-config/: no such file or directory"`), so it marked the sole app `vtpm-identity` as low priority even though it's the only/active app. Since `activeMap` contains only itself, `runningCount >= len(activeMap)` can never be satisfied, so the app stays gated until the hardcoded `waitForAppsToStartTimeout = 5 * time.Minute` fallback in `pkg/pillar/cmd/zedmanager/zedmanager.go` expires — `doActivate`/`doActivateTail` for the app's domain don't actually fire until `02:03:15–02:03:23`, i.e. ~5:06 after the reboot, well past the test's 306.9s `Eventually` budget, so SSH to `172.20.20.123:2222` genuinely had no reachable endpoint the whole time.

This is not a new issue: per the live ledger, the identical `checkLowPriorityApps`/`waitForAppsToStartTimeout` mechanism on this exact test (`TestAppVTPMIdentitySurvivesReboots`) has recurred on **2026-11-18 (run #24)**, **2026-11-20 (run #28)**, and **2026-11-23 (run #42)** — tonight is at least the 4th consecutive nightly occurrence of this known, unresolved zedmanager bug. No other failure in tonight's run shares this root cause (it's the sole `TestSecuritySuite` failure). No PR diff was provided for this investigation, so no relatedness judgment applies.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.00102548s (excluding download) waiting for app "4e53d146-f577-4de3-bf42-00ea8b2c396c" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** App-1's content tree (`b1ac1f61-ad0e-46e5-9348-3ebbd6b651e8`, image `lfedge/evetest-ubuntu-ctr:1.2`) is permanently stuck in `RESOLVING_TAG` (`State:101`, empty `ContentSha256`, no `ResolveStatus` ever published). Device logs show its `runResolveHandler` goroutine started at `03:07:28.694` and then never logged a "Resolving config" line, an error, or a retry — in contrast, app-2's resolve for the *same* image/tag hit (and recovered from) a registry `i/o timeout`/TLS-mismatch error with visible retry/backoff logging and succeeded by `03:09:22`. zedbox (pid 2886, 14 threads) is alive and not watchdog-tripped, so this is a wedged goroutine rather than a crash, and neither `resolveimg.go`, `syncop.go`, nor `resolveconfig.go` import `context`, meaning the OCI tag-resolve path still has no deadline on the underlying registry HTTP call — unchanged from prior occurrences.

This is the identical, already-documented recurring issue in the ledger: the exact same "stuck in `RESOLVING_TAG`, 5-minute timeout, wedged resolver with no `ResolveStatus`, no `context` import" signature appears for the same suite's `TestFlowLog`/`acl-app-1` failures earlier in this same run #42 (2026-11-23), and was first attributed to this missing-timeout code path on 2026-11-15 (run #19), recurring again on 2026-11-17 (run #22). This failure shares the same root cause as those earlier-in-run-#42 failures (both unresolved content-tree resolvers wedged with no deadline/timeout), making it a known, recurring, unfixed issue dating back to at least 2026-11-15.

No PR diff was provided for this investigation, so no relatedness verdict is given.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.000190714s (excluding download) waiting for app "6b55d4a4-71f5-471c-9386-59aced42f6d6" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed: volumemgr is otherwise running fine (periodic disk-metric updates continue every 10s), but nothing related to the volume `d242b6fc-...` / `CreateVolume`/`UnpackClientImage` has logged since 02:46:54, ~10 minutes ago, and `containerd --config /etc/containerd/user.toml` is alive but `ctr -n eve-user-apps image ls`/`snapshot ls` are empty — `Image.Unpack()` silently hung exactly as last night.

###### Root cause

`upgrade-test-app`'s volume is wedged in `CREATING_VOLUME` (`VolumeStatus.State:109/PrepareDone, SubState:2`) on this freshly-installed device. The logs show volumemgr's `CreateVolume` worker started at 02:46:54.920 (`CtrRemoveSnapshot` no-op, then `UnpackClientImage` for the content blob) and that is the **last log line ever emitted for this volume** — no success, no error, for ~10 minutes since, while `volumemgr`'s unrelated periodic work (disk metrics) keeps running normally every ~10s. Live `ctr -n eve-user-apps image ls`/`snapshot ls` both return empty even though `containerd --config /etc/containerd/user.toml` is alive, confirming `Image.Unpack()` is silently hung rather than erroring — not an OOM/disk-pressure issue (62GB free). This happened entirely during the app's first-ever volume creation, before any base-image upgrade/reboot step, so it's unrelated to the upgrade machinery itself.

This is a **known, recurring issue**: it is the identical signature (same test `TestEVEUpgradeKVMtoKVM`, same "last state: CREATING_VOLUME", same `UnpackClientImage`-then-silence pattern, same empty `ctr` image/snapshot output) recorded in the ledger for **last night's run, 2026-11-23 (run #42)** — that entry was itself a first-seen occurrence, so tonight is the 2nd consecutive night of this exact containerd `CreateVolume`/`Image.Unpack` hang. No PR diff was provided for this investigation, so no relatedness judgment is given.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```

Timed out after 1200.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

The device's single-node k3s cluster became `kubelet`-Ready at the Kubernetes level, but the kubevirt/CDI/longhorn control plane was still not converged 20 minutes later — live `kubectl get pods -A` shows `cdi-apiserver`, `cdi-deployment`, `cdi-uploadproxy` still `ContainerCreating`, and there's no `longhorn-system` namespace at all. Local device logs confirm `domainmgr` was still blocked at `04:20:40` (the very end of the window) with `"WaitForKubernetes not satisfied... kubevirt not ready: KubeVirt CR not yet Available"`, and `zedkube`'s `collectKubeStats()` was failing every ~30s with `"can't get VMIs the server could not find the requested resource (get virtualmachineinstances.kubevirt.io)"` — per `pkg/pillar/cmd/zedkube/kubestatscollect.go`, that error makes the function `return` before ever calling `pubKubeClusterInfo.Publish`, so `zedagent` never had anything new to forward to the controller. This is corroborated live: Adam has zero `ZiKubeCluster` info messages for this device across the entire run, which is why the test's `Eventually(clusterUpdates, 20m).Should(Receive(...))` never saw a value and ultimately failed with the gomega `ReceiveMatcher` error instead of a plain timeout.

This does **not** share a root cause with this run's earlier `TestEVEUpgradeKVMtoKVM` failure (that was an unrelated containerd `Image.Unpack` hang on a KVM device, with no kubevirt involvement). It does, however, belong to the same known, recurring failure class already in the ledger for this exact test: an overloaded single-node k3s VM failing to converge its kubevirt+CDI+longhorn control plane within the test's timeout, first seen 2026-11-19 (stuck `HALTING` on a post-upgrade `virt-api` webhook stall) and again on 2026-11-22/run #37 (`volumemgr` blocked on `WaitForKubernetes`/longhorn readiness). Tonight's manifestation — zero cluster-info ever published, causing a gomega `Receive`-matcher error instead of a plain state-timeout — is a new surface symptom of that same underlying resource-contention/convergence-speed problem, not a previously-recorded exact signature.
#### TestThreeNodesUpgrade

##### Failure

```
Failed to setup devices [edge-dev1 edge-dev2 edge-dev3]: rpc error: code = Unknown desc = failed to reconfigure disks for device "edge-dev1" after installation: failed to detach disk virtio0 from device "eve-547dcb59-edge-dev1": bad request: 400 Parameter verification failed. - {"virtio0":"unable to apply pending change virtio0 : can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout\n"}, EVE installation timed out or failed for device "edge-dev3", EVE installation timed out or failed for device "edge-dev2"
```

##### Claude's conclusion

Confirms no EVE devices ever came up (consistent with a pure host-side provisioning failure before pillar ever ran).

**Root cause:** This is a Proxmox host-side storage-lock contention failure on the `farfalle` host, not an EVE/pillar defect — `edge-dev1` failed the post-install disk-reconfigure step (detaching `virtio0`) because it couldn't acquire `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` within Proxmox's internal timeout, while `edge-dev2`/`edge-dev3`'s installations simply timed out, consistent with concurrent VM provisioning for all three nodes contending for the same ZFS-pool lock on `farfalle`. Live state confirms this: `evetest eve info` reports no onboarded devices at all, so the failure happened entirely at the hypervisor-provisioning layer before any pillar/zedbox code ran.

This does **not** share a root cause with the earlier `live-investigation.md` entries in this run (`TestEVEUpgradeKVMtoKVM`'s containerd `Image.Unpack` hang and `TestEVEUpgradeKubevirtToKubevirt`'s kubevirt/longhorn convergence stall) — both of those were in-VM pillar/kubevirt issues, whereas this one never got an EVE VM up at all.

This is a well-established **known, recurring issue**: the identical `pve-storage-farfalle-pve-zfs-pool` lock-timeout text has appeared repeatedly in the ledger — first seen 2026-11-17 (`TestPcibackErrorSuite/TestReportWarningsOnly`), then specifically for **this same test** `TestThreeNodesUpgrade` on 2026-11-20 and again 2026-11-22 (`TestEVEUpgradeKubevirtToKubevirt`'s 3rd suite failure) — all attributed to concurrent `qmcreate`/disk-operation contention for the ZFS-pool lock on the `farfalle` Proxmox host. Tonight's occurrence (surfacing during post-install disk detach rather than `qmcreate` itself) is simply a new entry point into this same long-running `farfalle` host-contention problem, now at least the 4th-5th occurrence since 2026-11-17.

## [2026-11-23 -- 0.0.0-17.0-stable-c6776e7c (run #42)](https://github.com/lf-edge/eve/actions/runs/45092013678)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/42/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.002s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x2c3c950ac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x2c3c9507f680>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

###### Root cause

Live evidence on the paused device confirms the identical signature already in the ledger: `evetest eve app-info passthrough-app` shows `passthrough-app` reach `state:RUNNING` with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but its `network:` list stays stuck at 4 entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — the passthrough `ethernet1` adapter never appears as a 5th network entry, exactly matching the test's `len:4`/"to have length 5" failure at `nicchange_test.go:177`.

This is the same long-standing bug documented previously: zedagent's app-info/metrics publisher builds `ZInfoApp.Network` only from virtual VIFs and never merges passthrough (`IoAdapterList`) adapters, a gap fixed on master (commit `979ea453c`) but still absent from `17.0-stable`. Per the ledger this exact `TestNetworkAdapterPassthrough` failure has recurred nightly on 2026-11-15, 17, 18, 19, 20, 21, and 22 — tonight (2026-11-23) is at least the 7th consecutive occurrence, a known unresolved backport gap rather than a new regression. No PR diff was provided for this investigation, so no relatedness judgment applies.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x2c3c950ac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x2c3c9507f680>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

###### Root cause

This is the same bug already investigated earlier in this run (`TestNetworkAdapterPassthrough`, len:4→5) and is a known, recurring, nightly-failing issue per `live-ledger.md` dating back to at least 2026-11-17 (recurring as `TestNetworkAdapterPassthroughChange` specifically on 2026-11-18, -20, -21, -22, and now -23 — at least a 5th consecutive occurrence of this exact test, and 7+ consecutive nights overall counting the sibling test).

Live `evetest eve app-info passthrough-app` confirms it directly: the app correctly reaches `state:RUNNING` after being reconfigured, with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but `network:` permanently stays at a single `vif0` entry (len:1) — `ethernet1` never appears as a 2nd network entry, which is exactly the `len:1`/"to have length 2" signature the `Eventually` at `nicchange_test.go:177` is stuck waiting on. In pillar, zedagent's app-info/metrics publisher builds `ZInfoApp.Network` only from virtual VIFs and never merges passthrough (`IoAdapterList`) adapters. The fix exists on master (commit `979ea453c`, "zedagent: report passthrough NICs in app info and metrics") but `git merge-base --is-ancestor 979ea453c HEAD` confirms it is still **absent** from `17.0-stable` (current HEAD `c6776e7ce`) — this is the known unfixed backport gap, not a new bug.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"LCLB7LVY"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd9"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd6"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"nbd14"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd12"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd3"}  storageList:{device:"nbd10"}  storageList:{device:"nbd4"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd5"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  bootTime:{seconds:1795396180}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-c6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"a6d8adaf-d725-4e95-8812-8783274e9406"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-c6776e7c-kvm-amd64 at 2026-11-23T01:08:58.994467986Z\n"  lastRebootTime:{seconds:1795396138  nanos:988012268}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795396317  nanos:805515657}  lastFailed:{seconds:1795396337  nanos:335017624}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795396337  nanos:334910822}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e983e289-f2fb-4f24-996a-b0b7cf25ce08"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795396317  nanos:805515657}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795396108  nanos:603026081}  lastFailed:{seconds:1795396352  nanos:380646075}  lastSucceeded:{seconds:1795396238  nanos:459093991}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795396354  nanos:686201808}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e983e289-f2fb-4f24-996a-b0b7cf25ce08"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795396108  nanos:603026081}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795396354  nanos:686201506}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795396212  nanos:298522832}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x11\tNRd9_\xa1UO\x95\x1e\x17\x85\xb1\xea\xd0t2wJ\x97\xbd\xb2\x15f\xfd\x06\\\x10\xa4P"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This failure is a continuation of a well-documented, long-standing issue.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the classic PNAC-disable/DPC-fallback oscillation: the new cycle-1 DPC entry (`TimePriority 01:11:57`, `PNAC.Enabled:false` — the disable/pre-auth-VLAN step) never succeeds (`LastSucceeded: 0001-01-01`), failing with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" (i.e. it can't reach the controller from the pre-auth VLAN). `dpcmanager` therefore stays on `CurrentIndex:1`, the stale prior DPC (`TimePriority 01:08:28`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself now fails with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" since the enrolled cert was already removed as part of cycle 1 — matching the device-info error exactly. `eth0` remains live at `172.20.10.123` (the authenticated VLAN), confirming the port never actually moved, which is why the test's `Eventually` (waiting for "cert removed + PNAC disabled + port on pre-auth VLAN" simultaneously) times out at 300s.

This is a known, recurring, unresolved issue per `live-ledger.md`: the identical PNAC-disable/DPC-fallback oscillation has recurred in `TestPNACWithoutProxy` (and the `WithProxy` variant) on 2026-11-17, 18, 19, 20, 21, and again 2026-11-22 — tonight is at least the seventh consecutive nightly occurrence, not a new regression. No PR diff was given for this run, so no relatedness judgment applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"E6WWGRX0"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd13"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd15"}  storageList:{device:"nbd14"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd5"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd10"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/"  total:3898}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd1"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  bootTime:{seconds:1795398462}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-c6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"6c287337-61bb-4274-a245-212b955c8531"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-c6776e7c-kvm-amd64 at 2026-11-23T01:47:01.84395877Z\n"  lastRebootTime:{seconds:1795398421  nanos:842082191}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795398545  nanos:106250385}  lastFailed:{seconds:1795398561  nanos:607564875}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795398561  nanos:607466932}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"25d4aef5-00e8-4839-a2c4-69ec9f64bf71"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795398545  nanos:106250385}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795398388  nanos:697889042}  lastFailed:{seconds:1795398576  nanos:665895546}  lastSucceeded:{seconds:1795398526  nanos:470792748}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795398578  nanos:952830183}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"25d4aef5-00e8-4839-a2c4-69ec9f64bf71"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795398388  nanos:697889042}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795398578  nanos:952830001}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795398484  nanos:294823582}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x11\tNRd9_\xa1UO\x95\x1e\x17\x85\xb1\xea\xd0t2wJ\x97\xbd\xb2\x15f\xfd\x06\\\x10\xa4P"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Confirmed live: `eth0` is still on `172.20.10.123/24`, the authenticated/post-auth VLAN — it never moved to the pre-auth VLAN, exactly matching the stuck-DPC pattern.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the same PNAC-disable/DPC-fallback oscillation documented in the already-investigated `TestPNACWithoutProxy` failure in this same run: the new cycle-1 DPC entry (`TimePriority 01:49:05`, `PNAC.Enabled:false`, the disable/pre-auth-VLAN step) has `LastSucceeded: 0001-01-01` and keeps failing with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" — it can't reach the controller once on the pre-auth VLAN. `dpcmanager` therefore stays pinned on `CurrentIndex:1`, the stale prior DPC (`TimePriority 01:46:28`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which now fails with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" since the enrolled cert was already removed in step 1. Live `ip addr show eth0` confirms the port is still at `172.20.10.123/24`, the authenticated VLAN, so it never actually moved — hence the test's `Eventually` (waiting for cert-removed + PNAC-disabled + pre-auth-VLAN simultaneously) times out at 300s.

This is the identical mechanism as the `TestPNACWithoutProxy` failure already analyzed earlier in this run (just the `WithProxy` variant), and per `live-ledger.md` it's a known, recurring, unresolved issue affecting both PNAC test variants on nearly every nightly run from 2026-11-15/17 through 2026-11-22 — tonight is a continuation, not a new regression.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:172 with:
the surviving VMIRS must be the NEW generation "failover-purge-app-032a8-1", not a stale one
Expected
    <string>: failover-purge-app-032a8-0
to equal
    <string>: failover-purge-app-032a8-1
```

##### Claude's conclusion

This confirms the exact same deadlock mechanism documented repeatedly in the ledger, still looping live right now on edge-dev3. This is sufficient evidence.

No PR diff was given for this investigation, so no relatedness judgment is needed.

**Root cause:** This is the identical `zedkube`/`zedmanager` failover-detection deadlock documented extensively in the ledger's "stale generation-0 survives" variant. Live evidence on edge-dev3 confirms: `kubectl get vmirs,vmi,pods -n eve-kube-app` shows only the old-generation `failover-purge-app-032a8-0` VMIRS/VMI (pod `virt-launcher-failover-purge-app-032a8-0z6vlr-wpbmw`, running ~17-24 min), with no generation-`1` object ever created despite the purge. Live `zedbox` logs on edge-dev3, still looping at the moment of investigation (04:36), show `zedkube.checkAppsFailover` repeatedly logging `pod virt-launcher-failover-purge-app-032a8-0z6vlr-wpbmw, looking for cont failover-purge-app-032a8-1` — the pod-name match against the new post-purge generation never succeeds because the actually-running pod is still named for the old generation. This keeps `IsDNidNode=false`/`ScheduledOnThisNode=false`/`AppKubeStatus=NotInCluster`, so `zedmanager.getKubeAppActivateStatus` reports `onTheDevice false` continuously and `publishAppInstanceStatus` stays permanently "suppressed," meaning no new-generation domain config is ever handed to `domainmgr` and the stale generation-0 VMIRS just sits there through the 900s timeout.

This is a known, recurring, unresolved issue per the ledger — this specific "stale generation-0 survives" failure variant was first documented 2026-11-15 (run #19) and has recurred on at least 2026-11-17, 2026-11-18, and 2026-11-22, alongside a related "zero VMIRS found" variant of the same underlying `zedkube` pod-name-matching deadlock on other nights (2026-11-19 through 2026-11-22). Tonight's occurrence is simply the latest in that same long-running, unfixed chain — not a new bug.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```
Timed out waiting for cluster node "edge-dev" to become ready
```

##### Claude's conclusion

Known/recurring since 2026-11-18 (first occurrence), repeating 11-19, 11-22, and now 11-23 — four nights of the same failure mode.

###### Root cause

Live evidence confirms the same recurring resource-starvation pattern seen on 2026-11-18, 11-19 and 11-22: `vmstat` on the paused `edge-dev` shows 26–38% iowait with multiple processes blocked, `/proc/loadavg` reports a load average of 7.6–9.1 on a 4-vCPU VM with only 200Mi free RAM, and `evetest eve kubectl get pods -A` shows the longhorn CSI stack (`discover-proc-kubelet-cmdline`, `engine-image-ei-*`, `instance-manager-*`) still stuck in `ContainerCreating` well into bring-up, alongside a `cdi-apiserver` and `virt-controller` pod that have already each restarted once — the exact contradictory signature the ledger describes (k8s `Ready=true` while `evetest cluster info` reports `storage:{health:SERVICE_STATUS_FAILED}`). The mechanism is `TestVaultZvolTrimReclaimsBlocks`'s own heavy zvol-trim I/O competing with k3s/kine control-plane writes and the simultaneous first-boot kubevirt+CDI+longhorn bring-up, all crammed onto a single 4vCPU/8GB test VM, starving `WaitForClusterNodeIsReady` within its timeout window.

This is a **known, recurring issue**, first recorded in the ledger on 2026-11-18 (run #24, noted then as the first occurrence), reproducing again on 2026-11-19 (run #26) and 2026-11-22 (run #37, where it manifested slightly differently as under-reclaimed trim after the cluster did come up), and now a fourth time tonight with the classic full timeout signature — an ongoing resource-contention problem with this specific test rather than a new bug.
#### TestZFSDiskLayout

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 106 creation: task failed on Proxmox: unable to create VM 106 - cannot import from 'local:import/ev-eve-0bee873a-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:001F4E07:849E10A7:6B03A9E3:qmcreate:106:root@pam:)
```

##### Claude's conclusion

Confirmed: VM creation failed and teardown already ran automatically (before my own "no EVE devices" check), purely a Proxmox host-side failure that occurred before EVE ever booted — no pillar/zedbox state exists to inspect.

**Root cause:** This is a Proxmox host-side storage-lock timeout, not an EVE/pillar defect: `qmcreate:106`'s qcow2 import for `edge-dev` on the `farfalle` host failed waiting on `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool`, and the broker tore the device down immediately afterward (confirmed live — `evetest eve info`/`sdn status` report no onboarded device/SDN). This does **not** share a root cause with the other failure already investigated in this run (`TestVaultZvolTrimReclaimsBlocks`, a cluster-readiness timeout from in-VM resource contention) — this one never got an EVE VM up at all. This is a **known, recurring issue**: the identical lock file and error text (`can't lock file '.../pve-storage-farfalle-pve-zfs-pool' - got timeout`) appears repeatedly in the ledger — first seen 2026-11-17 (`TestPcibackErrorSuite/TestReportWarningsOnly`), again 2026-11-20 (`TestThreeNodesUpgrade`), and again 2026-11-22 (`TestEVEUpgradeKubevirtToKubevirt`'s 3rd suite failure) — all the same class of concurrent `qmcreate`/ZFS-storage-lock contention on the `farfalle` Proxmox host, now recurring a fourth time tonight.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.001015243s (excluding download) waiting for app "bc819679-5c92-4d4b-a0ed-fe251b877a07" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

No matches — this exact signature hasn't appeared in the ledger before.

###### Root cause

The paused device confirms `upgrade-test-app`'s volume (`126ecfbf-...`) is still stuck in `CREATING_VOLUME`/`PrepareDone` (`VolumeStatus.State:109, SubState:2`, no `Error` set). This is a brand-new, freshly-installed device (installer finished at 02:10:00, first boot ~02:11-02:13) deploying its very first app — content download/verify/latch all completed normally and the content tree reached `LOADED` at 02:15:22. Volumemgr then kicked off the volume's `CreateVolume` worker job at 02:15:24, logged `CtrRemoveSnapshot: unable to remove snapshot ... does not exist: not found` (a harmless pre-cleanup no-op since nothing existed yet) immediately followed by `UnpackClientImage: for image :33eda2ea-...`, and **that is the very last log line ever produced for this volume** — no error, no success, no further `VolumeWorkResult` lookup succeeding, for the ~9 minutes since. Live inspection corroborates this: `ctr -n eve-user-apps image ls` and `snapshot ls` both return completely empty, meaning containerd's `Image.Unpack()` call never created anything and never returned — it's silently hung rather than erroring, with zedbox/containerd processes still alive and no OOM/disk-space pressure (62GB free). This happened entirely before any base-image upgrade/reboot activity began (IMGA still active, IMGB still `INITIAL`), so it's unrelated to the upgrade machinery itself — it's a plain volumemgr/containerd `CreateVolume` hang on first app deploy to a fresh device.

This doesn't match either of the two superficially-similar "stuck in `CREATING_VOLUME`" ledger entries (the `lps-app` post-reboot containerd/snapshot desync, or the `mgmtproxy-test-app` kubevirt/CDI-uploadproxy race) — neither applies here (no reboot preceded this, and this isn't a kubevirt-clustered device). A ledger search for `UnpackClientImage`/`CtrRemoveSnapshot` found no prior hits, so this looks like a new, not-previously-recorded failure mode rather than a known/recurring issue.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.000649605s (excluding download) waiting for app "8d14f43a-a665-4b7e-825b-4e383c7a23c0" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: INITIAL)
```

##### Claude's conclusion

###### Root cause

The app never left `INITIAL` because **volumemgr itself was still blocked** in its kubernetes/longhorn readiness gate (`pkg/pillar/cmd/volumemgr/volumemgr.go:401`, `kubeapi.WaitForKubernetes(..., WaitForLonghorn: true)`, added by commit `db1b106e8` "hold app volume creation until controllers are recycled") — it logged `volumemgr run: wait for kubernetes` at 03:20:21 and never emitted another subscription/processing log afterward (no `Subscribe(zedagent/VolumeConfig)`, no mention of the app's content-tree `b6f30c6e...` or volume `8363eae7...` at all, even though zedagent published them at 03:37:00 and zedmanager logged "Waiting for all new volumes" at 03:37:06). Live `kubectl get pods -A` confirms why the gate hasn't opened: `longhorn-system`'s CSI pods (`csi-attacher/provisioner/resizer/snapshotter/csi-plugin`) are still `ContainerCreating`/pulling images <2 minutes before investigation, and `cdi-operator`, `virt-operator`, `longhorn-manager`, and `longhorn-driver-deployer` have each restarted 1-2 times in the last ~5-14 minutes — classic symptoms of the 4-CPU/8GB single-node k3s VM struggling to converge its kubevirt+CDI+longhorn control plane, reflected in `publishKubeClusterInfo`'s `storage:{health:SERVICE_STATUS_FAILED}` at 03:36:15.

This does **not** share a root cause with this run's earlier `TestEVEUpgradeKVMtoKVM` failure (that was a plain KVM `containerd.Unpack` hang unrelated to kubevirt/longhorn). It does share the same underlying mechanism — an overloaded single/multi-node k3s cluster where longhorn/CDI/kubevirt pods crash-loop on leader-election losses and CSI pods sit in `ContainerCreating` for minutes — as the 2026-11-19 (run #26) `TestThreeNodesUpgrade` ledger entry, though that was a 3-node cluster and this is `TestEVEUpgradeKubevirtToKubevirt`'s single node; the ledger has no prior entry for this exact "stuck in `INITIAL`/volumemgr wedged on `WaitForKubernetes`" signature on this specific test, so it appears to be a new manifestation of a known class of resource-contention issue rather than a previously-tracked recurring failure of this test itself (whose prior failures were `HALTING` post-upgrade-webhook stalls, not stuck-`INITIAL` pre-upgrade deploys).
#### TestThreeNodesUpgrade

##### Failure

```
Failed to setup devices [edge-dev1 edge-dev2 edge-dev3]: rpc error: code = Unknown desc = failed to setup device "edge-dev2" for installation: failed waiting for VM 109 creation: task failed on Proxmox: unable to create VM 109 - cannot import from 'local:import/ev-eve-71c8c9e8-edge-dev2-1.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:00200E17:84A452B8:6B03B9E8:qmcreate:109:root@pam:), failed to setup device "edge-dev3" for installation: failed waiting for VM 110 creation: task failed on Proxmox: unable to create VM 110 - cannot import from 'local:import/ev-eve-71c8c9e8-edge-dev3-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:00200E67:84A453F9:6B03B9EB:qmcreate:110:root@pam:)
```

##### Claude's conclusion

Confirms "No EVE devices found" — consistent with prior similar failures where no EVE image ever booted since provisioning failed at the Proxmox host level, before any device existed. There's no SDN/device state to inspect further.

This failure is a pure Proxmox host-side provisioning failure, and matches an established recurring pattern exactly: `can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout` during `qmcreate`, occurring when multiple VMs (here edge-dev1/2/3 for `TestThreeNodesUpgrade`) are imported concurrently on the `farfalle` Proxmox host and contend for its ZFS-pool storage lock. `evetest eve info` confirms no EVE device was ever created (teardown already ran), so there's no pillar/zedbox state to inspect — the failure happened entirely at VM-provisioning time on the hypervisor host.

This is a known/recurring issue: the identical lock-file text has appeared in the ledger for `TestThreeNodesUpgrade` itself on 2026-11-20 (VM 108) and for `TestPcibackErrorSuite/TestReportWarningsOnly` on 2026-11-17 (VM 111), both attributed to `farfalle` struggling under concurrent `qmcreate`/storage-import load — so this is at least the third occurrence of this exact signature since 2026-11-17. It does not share a root cause with this run's earlier investigated failures (`TestEVEUpgradeKVMtoKVM`'s containerd `Unpack` hang and `TestEVEUpgradeKubevirtToKubevirt`'s kubevirt/longhorn readiness stall) — those were pillar/in-VM issues, while this is purely Proxmox host infrastructure contention on `farfalle`, unrelated to EVE/pillar code.

## [2026-11-22 -- 0.0.0-17.0-stable-c6776e7c (run #37)](https://github.com/lf-edge/eve/actions/runs/44969326123)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/37/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x80dbdb2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x80dbdb192c0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescripto...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

Live evidence confirms the exact same signature already in the ledger: `evetest eve app-info passthrough-app` shows the app reach `state:RUNNING` with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but its `network:` list remains stuck at 4 entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — `ethernet1` never gets added as a 5th network entry, matching the `len:4`/`to have length 5` test failure exactly.

**Root cause:** `zedagent`'s app-info/metrics publisher builds `ZInfoApp.Network` only from virtual VIFs and never merges passthrough (`IoAdapterList`) adapters. The fix (commit `979ea453c`, "zedagent: report passthrough NICs in app info and metrics") exists on master but is confirmed **absent** from `17.0-stable` (`git merge-base --is-ancestor` returns ABSENT against current HEAD). This is a known, recurring, unfixed backport gap already documented in `live-ledger.md` as occurring on 2026-11-17, 18, 19, 20, and now 21 — this is at least the sixth consecutive night this exact issue has reproduced. No PR diff was given for this run, so no relatedness judgment is needed.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x80dbdb2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x80dbdb192c0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescripto...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

###### Root cause

This is the same bug as the already-investigated `TestNetworkAdapterPassthrough` failure in this same run, and it's the same known/recurring gap documented in the ledger (seen nightly since at least 2026-11-17 through today).

Evidence from `gotest.json` for `TestNetworkAdapterPassthroughChange`: the test deploys app `passthrough-app`, lets it reach RUNNING with just one virtio NIC (`vif0`), then pushes config version 3 adding adapter `eth1` as a passthrough device. The app correctly restarts (HALTED→BOOTING→RUNNING) and the in-guest `ip addr` output confirms `eth1` is actually attached and up inside the VM. However, from `02:10:54` through `02:14:57` (180s of polling), zedagent's reported app info (`network[0]`) never shows more than the original `vif0` entry — the passthrough `eth1` adapter is never added to `ZInfoApp.Network`, so the test's `Eventually(...).Should(HaveLen(2))` at `nicchange_test.go:177` times out.

This matches exactly the root cause already identified for the earlier `TestNetworkAdapterPassthrough` failure in this run: zedagent's app-info/metrics publisher only builds `ZInfoApp.Network` from virtual VIFs and never merges passthrough (`IoAdapterList`) adapters — a fix for this exists on master (commit `979ea453c`) but is absent from `17.0-stable`. Per the ledger this has been failing nightly since at least 2026-11-17, so this is the same long-standing backport gap, not a new or distinct bug.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"9IFMELHA"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd13"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd7"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd14"}  storageList:{device:"nbd12"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd1"}  storageList:{device:"nbd3"}  storageList:{device:"nbd6"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd8"}  storageList:{device:"nbd2"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  bootTime:{seconds:1795312845}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr44969326123-17.0.1-lts-80-gc6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"de2a614b-e947-44ed-8819-99aaaf88b65b"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-pr44969326123-17.0.1-lts-80-gc6776e7c-kvm-amd64 at 2026-11-22T02:00:03.208730948Z\n"  lastRebootTime:{seconds:1795312803  nanos:221794146}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795312950  nanos:41165586}  lastFailed:{seconds:1795312966  nanos:557200585}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795312966  nanos:557079494}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e93e7b6b-e527-4591-9b68-7d4140b47d3e"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795312950  nanos:41165586}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795312772  nanos:134636748}  lastFailed:{seconds:1795312981  nanos:619756350}  lastSucceeded:{seconds:1795312911  nanos:963306180}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795312986  nanos:961560654}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"e93e7b6b-e527-4591-9b68-7d4140b47d3e"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795312772  nanos:134636748}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795312986  nanos:961560013}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795312867  nanos:503009992}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xc8e\x92\x95t\n\xf6z\xc4gW%𤋮\x1f;\xe4,\"\xc9\x0f$\xad\xc2\xc0Vl\x03e,\xda"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This matches the same known, recurring pattern documented in the ledger.

**Root cause:** Live evidence on the paused device confirms the identical oscillation documented repeatedly in the ledger: `DevicePortConfigList/global.json` shows the new cycle-1 DPC (TimePriority `02:02:30`, `PNAC.Enabled:false`, the disable/pre-auth-VLAN step) never succeeding (`LastSucceeded: 0001-01-01`) because it can't reach the controller from the pre-auth VLAN (`src IP 172.20.20.123`, `context deadline exceeded`), so `dpcmanager`/`CurrentIndex:1` falls back to the prior DPC (TimePriority `01:59:32`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself now fails with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed as part of cycle 1. `eth0` is still live at `172.20.10.123/24`, confirming the port never actually moved to the pre-auth VLAN — exactly the condition the test's `Eventually` is stuck waiting for at 300s. This is the same `TestPNACWithoutProxy` PNAC-disable/DPC-fallback oscillation recorded in `live-ledger.md` as a known, recurring, unresolved issue first seen 2026-11-17 and repeated on 2026-11-18, 2026-11-19, and 2026-11-20/21 — tonight is at least the fifth consecutive occurrence, not a new regression. No PR diff was provided, so no relatedness judgment applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"O0ZELVGU"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd8"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/hostfs"  total:280}  storageList:{device:"nbd9"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd4"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd7"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd13"}  storageList:{device:"nbd2"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd1"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd0"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{device:"nbd11"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd10"}  bootTime:{seconds:1795315058}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-pr44969326123-17.0.1-lts-80-gc6776e7c-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"d15d505a-ec58-4d4b-9169-bd7fa68f8326"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-pr44969326123-17.0.1-lts-80-gc6776e7c-kvm-amd64 at 2026-11-22T02:36:56.858017803Z\n"  lastRebootTime:{seconds:1795315016  nanos:849759130}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795315156  nanos:100651245}  lastFailed:{seconds:1795315172  nanos:864597716}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795315172  nanos:864463122}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"54a62d48-ebad-47d7-bbe2-78073e7a94c3"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795315156  nanos:100651245}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795314984  nanos:931604480}  lastFailed:{seconds:1795315187  nanos:938552409}  lastSucceeded:{seconds:1795315132  nanos:704747982}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795315190  nanos:220681074}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"54a62d48-ebad-47d7-bbe2-78073e7a94c3"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795314984  nanos:931604480}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795315190  nanos:220680682}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795315085  nanos:929763313}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xc8e\x92\x95t\n\xf6z\xc4gW%𤋮\x1f;\xe4,\"\xc9\x0f$\xad\xc2\xc0Vl\x03e,\xda"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

Live evidence confirms the identical, well-documented oscillation. This is enough to write the conclusion.

###### Root cause

Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the exact same PNAC-disable/DPC-fallback oscillation documented in both the earlier investigation in this run (`TestPNACWithoutProxy`) and the ledger: the new DPC entry (TimePriority `02:39:16`, `PNAC.Enabled:false`, the cycle-1 disable/pre-auth-VLAN step) has `LastSucceeded: 0001-01-01` — it never succeeds because it can't reach the controller from the pre-auth VLAN (`src IP 172.20.20.123`, "context deadline exceeded"). `dpcmanager` is therefore stuck on `CurrentIndex:1`, the stale prior DPC (TimePriority `02:36:24`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself now fails since the enrolled SCEP cert was already removed in the test's step 1 ("No certificate enrollment status found for SCEP profile \"new-scep-profile\""). `eth0` is confirmed still live at `172.20.10.123/24`, the authenticated VLAN, so the port never actually moved — the combined "PNAC disabled + pre-auth VLAN" state the test's `Eventually` polls for never becomes true, hence the 300s timeout.

This shares the same root cause as the `TestPNACWithoutProxy` failure already investigated earlier in this same suite run (`live-investigation.md`) — identical mechanism and signature, just the `WithProxy` test variant. Per `live-ledger.md`, this is a long-standing known/recurring issue: the PNAC-disable/DPC-fallback oscillation first appeared 2026-11-15/17 and has recurred on nearly every nightly run since (2026-11-17 through 2026-11-21), affecting both `TestPNACWithProxy` and `TestPNACWithoutProxy`. Tonight's failure is a continuation of that same unresolved bug, not a new regression.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

Both surviving nodes confirm the same deadlock, permanently stuck. This is enough evidence. No PR diff was supplied with this task, so no relatedness verdict is needed.

**Root cause:** Confirmed live on both surviving nodes (edge-dev2, edge-dev3) for app `failover-purge-app` / UUID `5d19d1d6-419a-40e5-826b-bdab9a88b922`: after `edge-dev1` (the DNID node) was powered off at 03:40:05 and the purge was issued (checkpoint reached 03:48:00), `kubectl get vmirs,vmi,pods -n eve-kube-app` on both surviving nodes shows **zero objects** — nothing was ever recreated. Live `zedbox` logs show the same permanent-suppression loop on both nodes, still looping as of right now (04:04): `zedkube.checkAppsStatus` repeating `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `zedmanager.getKubeAppActivateStatus` logging `not designated, ... onTheDevice false` continuously, and `publishAppInstanceStatus` permanently "suppressed" — so no new domain config is ever handed to `domainmgr` and no VMIRS of any generation is created.

This is the same known, recurring `zedkube`/`zedmanager` failover-detection deadlock tracked in `live-ledger.md`, first documented 2026-11-15 (run #19) and recurring on nearly every subsequent nightly run (2026-11-17, 2026-11-18, 2026-11-19, 2026-11-20, 2026-11-21) — tonight is at least its 7th consecutive/near-consecutive occurrence. The exact failure variant (zero VMIRS found, vs. the "stale generation-0 survives" variant) previously appeared on 2026-11-19 and 2026-11-20, so this is not a new issue — it's the same unresolved product bug in the zedkube pod-name-matching / failover-detection logic.

## [2026-11-21 -- 0.0.0-17.0-stable-205b9f1e (run #32)](https://github.com/lf-edge/eve/actions/runs/44847444403)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/32/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0xcdd20a2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0xcdd20a154a0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescripto...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

This is the same known, recurring issue already in the ledger (first seen 2026-11-17, repeated 2026-11-18, 2026-11-19, and 2026-11-20) — tonight is at least a fifth consecutive occurrence.

**Root cause:** Live `evetest eve app-info passthrough-app` shows `passthrough-app` reach `state:RUNNING` with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but its `network:` list only ever contains the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`) — `ethernet1` is never added, exactly matching the `len:4`/`to have length 5` signature the test is stuck on at `nicchange_test.go:177`. In pillar, `zedagent`'s app-info/metrics publisher builds `ZInfoApp.Network` solely from the app's virtual interface list, never merging passthrough (`IoAdapterList`) adapters. The fix, commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), exists on master but `git merge-base --is-ancestor` confirms it is **not** present on `17.0-stable` (current HEAD `dc1e7b55f`). Per `live-ledger.md`, this exact failure (same test, same root cause, same signature) was already recorded on 2026-11-17, 2026-11-18, 2026-11-19, and 2026-11-20 — tonight is at least the fifth consecutive night reproducing this same known, unfixed backport gap, not a new issue.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15abc60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204538, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0xcdd20a2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e16a0,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0xcdd20a154a0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescripto...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

**Root cause:** Confirmed live via `evetest eve app-info passthrough-app` — the app reaches `state:RUNNING` with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but `network:` permanently stays at just `vif0` (len:1), never adding `ethernet1` (which would make it len:2, matching the `to have length 2` the test is stuck waiting on). This is `zedagent`'s app-info publisher building `ZInfoApp.Network` only from virtual VIFs and never merging passthrough (`IoAdapterList`) adapters. The fix, commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), is confirmed still absent from `17.0-stable` (`git merge-base --is-ancestor` fails against current HEAD `205b9f1e6`).

This shares the exact same root cause already documented in this run's `live-investigation.md` for `TestNetworkAdapterPassthrough` (the len:4→5 variant), and matches the identical `TestNetworkAdapterPassthroughChange` entry in `live-ledger.md` from 2026-11-20 (run #28), which in turn traces back to the same bug first seen 2026-11-17 for `TestNetworkAdapterPassthrough`. This is a known, recurring, unfixed backport gap — now its second consecutive-night occurrence as `TestNetworkAdapterPassthroughChange` specifically, and at least the sixth overall occurrence of this root cause across the two sibling tests since 2026-11-17.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"VXJTL7P2"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"nbd5"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd14"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd12"}  storageList:{device:"nbd3"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/hostfs"  total:279}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/config"  total:5}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd13"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd10"}  storageList:{device:"nbd8"}  storageList:{device:"nbd4"}  storageList:{device:"nbd15"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/"  total:3898}  bootTime:{seconds:1795223261}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-205b9f1e-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"ab9ba9be-8a87-4baa-b48c-9589cc98b2ab"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-205b9f1e-kvm-amd64 at 2026-11-21T01:07:00.223599995Z\n"  lastRebootTime:{seconds:1795223220  nanos:211355908}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795223680  nanos:717713042}  lastFailed:{seconds:1795223697  nanos:160418576}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795223697  nanos:160316848}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"c7ecc520-6bf8-40aa-bc5f-8340772cb4c3"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795223680  nanos:717713042}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795223190  nanos:40264049}  lastFailed:{seconds:1795223712  nanos:206032205}  lastSucceeded:{seconds:1795223621  nanos:810138029}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795223714  nanos:606604141}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"c7ecc520-6bf8-40aa-bc5f-8340772cb4c3"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795223190  nanos:40264049}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795223714  nanos:606603927}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795223294  nanos:637092013}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x89\xf3}r\xfa\xe8\xdc,\n\x9dbo\xe3\x89[)\\\n\xf6Q\xb2\xdbh :e̘x\xd6ۥ"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the new DPC entry (TimePriority `01:14:40`, `PNAC.Enabled:false`, the cycle-1 disable/pre-auth-VLAN step) never succeeds (`LastSucceeded: 0001-01-01`) because it cannot reach the controller from the pre-auth VLAN (`src IP 172.20.20.123`, `context deadline exceeded`). `dpcmanager` then falls back to the stale prior DPC (`CurrentIndex:1`, TimePriority `01:06:30`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself fails PNAC validation with "No certificate enrollment status found for SCEP profile" since the enrolled cert was already removed as part of cycle 1. The live `eth0` interface is still at `172.20.10.123/24`, confirming the port never actually moved to the pre-auth VLAN — exactly the simultaneous condition the test's `Eventually` is stuck waiting for, hence the 300s timeout. This is the identical signature previously analyzed on this same branch, and per `live-ledger.md` this exact PNAC-disable/DPC-fallback oscillation has recurred on 2026-11-17 (`TestPNACWithProxy`), 2026-11-18, 2026-11-19 (both `TestPNACWithoutProxy` and `TestPNACWithProxy`), and now again tonight (2026-11-20/21) — a known, recurring, unresolved issue rather than a new regression. No PR diff was provided for this run, so no relatedness judgment applies.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7797  storage:42022  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"UD4FDCC6"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/config"  total:5}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda9"  total:43001  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd1"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/hostfs"  total:279}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"vda2"  total:10240  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd12"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd3"}  storageList:{device:"nbd9"}  storageList:{device:"vda1"  total:2048  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"vda4"  total:5  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/"  total:3898}  storageList:{mountPath:"/persist"  total:42022  storageLocation:true}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/nettrace"}  storageList:{device:"vda3"  total:10240  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  bootTime:{seconds:1795225827}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-17.0-stable-205b9f1e-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"82d69579-204c-4e4d-83b0-304df4824e39"  lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-205b9f1e-kvm-amd64 at 2026-11-21T01:49:45.196740804Z\n"  lastRebootTime:{seconds:1795225785  nanos:188238328}  systemAdapter:{currentIndex:1  status:{version:1  key:"zedagent"  timePriority:{seconds:1795225974  nanos:571679545}  lastFailed:{seconds:1795225991  nanos:97044712}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  proxy:{}  dns:{}  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"  timestamp:{seconds:1795225991  nanos:96936969}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"8728dc51-a0d0-4a1f-ad43-dff0cc5c6295"  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795225974  nanos:571679545}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}  status:{version:1  key:"zedagent"  timePriority:{seconds:1795225752  nanos:843284903}  lastFailed:{seconds:1795226006  nanos:179285791}  lastSucceeded:{seconds:1795225891  nanos:431998494}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.10.123"  defaultRouters:"172.20.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795226008  nanos:577795829}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"8728dc51-a0d0-4a1f-ad43-dff0cc5c6295"  mtu:1500  config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER  submitted_at:{seconds:1795225752  nanos:843284903}}  pnac_status:{enabled:true  err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\""  timestamp:{seconds:1795226008  nanos:577795547}  severity:SEVERITY_ERROR}}}  lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}}  restartCounter:1  HSMStatus:NOTFOUND  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795225849  nanos:500159323}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x89\xf3}r\xfa\xe8\xdc,\n\x9dbo\xe3\x89[)\\\n\xf6Q\xb2\xdbh :e̘x\xd6ۥ"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"scep.retry.interval"  value:{value:"300"  error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.deviceinfo.interval"  value:{value:"30"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testbetterinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  rebootConfigCounter:1  last_boot_reason:BOOT_REASON_REBOOT_CMD  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE  optional_capabilities:{hw_inventory_support:true}  device_name:"edge-dev"
```

##### Claude's conclusion

This confirms the identical mechanism live: `eth0` is still at `172.20.10.123/24` (not the pre-auth VLAN), and the `DevicePortConfigList` shows `CurrentIndex:1` pointing at the stale DPC entry with `PNAC.Enabled:true` and `CertEnrollmentProfileName:"new-scep-profile"` (whose enrolled cert was already removed), while the newer cycle-1 DPC entry (`PNAC.Enabled:false`, the correct disable step) has `LastSucceeded: 0001-01-01` because it can't reach `adam.evetest` from the pre-auth VLAN (`src IP 172.20.20.123`, `context deadline exceeded`).

**Root cause:** This is the same PNAC-disable/DPC-fallback oscillation already analyzed in this same run for `TestPNACWithoutProxy` (in `live-investigation.md`): the cycle-1 DPC entry that disables PNAC and expects the pre-auth VLAN never succeeds because the controller is unreachable from that VLAN, so `dpcmanager` falls back to the prior stale DPC which still has PNAC enabled and references the now-removed SCEP enrollment, producing the "No certificate enrollment status found" error the test is stuck waiting to clear. Live evidence (`ip addr show eth0` still `172.20.10.123/24`, `DevicePortConfigList` `CurrentIndex:1` with `PNAC.Enabled:true`/stale cert) confirms it exactly mirrors the earlier failure in this run. Per `live-ledger.md`, this is a known, recurring issue going back to 2026-11-17 (`TestPNACWithProxy`, run #22), repeating on 2026-11-18, 2026-11-19, and 2026-11-20 — this is at least the fifth consecutive nightly occurrence, not a new regression. No PR diff was provided for this investigation, so no relatedness verdict applies.
#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x9639d645580>: 
    failed to execute script over SSH for app 96fb9b09-ee40-4b50-adbe-df070205bcdc: Process exited with status 141 (stderr: )
    {
        msg: "failed to execute script over SSH for app 96fb9b09-ee40-4b50-adbe-df070205bcdc: Process exited with status 141 (stderr: )",
        err: <*ssh.ExitError | 0x9639d81e700>{
            Waitmsg: {status: 141, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

`TestIntermittentConnectivity` deliberately applies 20% packet loss on `eth0` via the SDN (`tc`-based `trafficControl.lossProbability: 20`, confirmed still active in `evetest sdn net-model`) and then, over that very same lossy link, opens an SSH session to the app's forwarded port (`172.20.20.123:2222` → app `10.50.0.2:22`) to run a script that pings `http-server.test`. The test log shows the SSH *connection* itself succeeded ("Connected to endpoint 172.20.20.123:2222 on attempt 1/3") but the remote *script execution* then exited with status 141 (SIGPIPE) rather than a connection error.

Live inspection shows the app and EVE device are otherwise completely healthy: `zedmanager` reports the app continuously `RUNNING`, `app-metrics` show steady, uninterrupted `vif0` traffic growth with no gaps, and pinging the app's internal IP (`10.50.0.2`) from the device's own namespace gives 0% loss. This points to the SIGPIPE being a side effect of the test's own fault injection — the externally-routed SSH session over the artificially 20%-lossy `eth0` link got disrupted mid-command (likely a `ping | ...` pipeline on the remote end losing its reader when the SSH channel glitched), rather than any EVE agent misbehaving.

This is a different test/suite mechanism from the PNAC DPC-fallback oscillation already analyzed earlier in this run (`TestPNACWithoutProxy`/`TestPNACWithProxy`), so it does not share that root cause. It also doesn't match the separate `TestDeviceIPv6Connectivity` timeout-vs-retest-interval race noted elsewhere in the ledger. `TestIntermittentConnectivity` with this SIGPIPE/status-141 signature does not appear anywhere in `live-ledger.md`, so this is a new failure signature, not a previously known recurring issue — though it plausibly reflects an inherent flakiness in how the test's SSH-over-deliberately-lossy-link diagnostic is implemented rather than a product bug.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:172 with:
the surviving VMIRS must be the NEW generation "failover-purge-app-acc4b-1", not a stale one
Expected
    <string>: failover-purge-app-acc4b-0
to equal
    <string>: failover-purge-app-acc4b-1
```

##### Claude's conclusion

This is a fully confirmed, exact match to the known recurring issue.

**Root cause:** This is the identical `zedkube`/`zedmanager` failover-detection deadlock already tracked in the ledger (first documented 2026-11-15/run #19, recurring 2026-11-17, 2026-11-18, and others as this "stale generation-0 survives" variant). Live evidence: `edge-dev1` (original DNID) was powered off at 02:01:22 to force failover, the app came up on `edge-dev3` with pod `virt-launcher-failover-purge-app-acc4b-0rkdf4-zl4tl` (generation `-0`), and the purge checkpoint was reached at 02:09:10 — but `kubectl get vmirs,vmi,pods -n eve-kube-app` on `edge-dev3` still shows only the **old** generation `-0` VMIRS/VMI (23m old), with no generation `-1` object ever created. `zedbox` logs on `edge-dev3` show the exact same mechanism as before: `zedkube.checkAppsFailover` repeatedly logs "pod virt-launcher-failover-purge-app-acc4b-0rkdf4-zl4tl, looking for cont failover-purge-app-acc4b-1" (never matching, since the live pod name is still the old generation), keeping `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `zedmanager.getKubeAppActivateStatus` logging `onTheDevice false` continuously, and `publishAppInstanceStatus` permanently "suppressed" — so no new-generation domain config is ever handed to `domainmgr`, and the stale generation-0 VMIRS simply sits there through the 900s timeout.

This shares the same root cause as the earlier ledger entries for this exact test and is a known, recurring issue dating back at least to 2026-11-15 (run #19), recurring again on 2026-11-17, 2026-11-18, and other nights since — this is at least its 5th documented occurrence, not a new bug.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```

fstrim should reclaim at least ~256 MiB of ghost blocks; trimmed 183631872 bytes (output: "/persist/vault: 175.1 MiB (183631872 bytes) trimmed\n")
Expected
    <int64>: 183631872
to be >=
    <int>: 209715200
```

##### Claude's conclusion

###### Root cause analysis

Live inspection confirms the test ran into the same resource-contention window documented previously for this suite, just manifesting as a different symptom. At the moment the fstrim assertion failed (01:52:34), `kubectl get pods -A` shows the entire kubevirt+CDI+longhorn stack still mid first-boot bring-up on this 4-vCPU/8GB VM — `virt-handler` still `0/1` ready, `longhorn-csi-plugin` `2/3` ready, and CSI/instance-manager/virt-controller pods only 14s–2m40s old, all started within the preceding couple of minutes right after the cluster became ready at 01:52:15. `vmstat` at that time shows load average 9.41 with up to 7 processes blocked on I/O and 23–25% iowait, and `ps aux` shows ZFS write-issue/interrupt kernel threads (`z_wr_iss`, `z_wr_int`) consuming 4–7% CPU each; `/proc/diskstats` for `zd16` (the `/persist/vault` zvol) shows ~434s of cumulative write time against only a few minutes of uptime — i.e. the zpool backing the vault was under sustained heavy concurrent write load from the simultaneous kubevirt/CDI/longhorn startup exactly when the test attempted to measure how many ghost blocks fstrim could reclaim, plausibly leaving some blocks not yet free/trimmable (183.6 MiB reclaimed vs. ~200 MiB expected).

This shares the same underlying root cause already recorded in the ledger for `TestVaultZvolTrimReclaimsBlocks` on 2026-11-18 and 2026-11-19 ("heavy zvol-trim I/O competing with k3s/kine/etcd writes and simultaneous first-boot kubevirt+CDI+longhorn bring-up on a single 4vCPU/8GB VM"), making this a known/recurring resource-contention problem with this test going back at least to 2026-11-18. However, the specific failure signature is new: the prior two occurrences timed out entirely in `WaitForClusterNodeIsReady` before the test could even reach the trim step, whereas tonight the cluster became ready in ~2 minutes and the test proceeded to fstrim, which then under-reclaimed due to residual contention — a milder manifestation of the same systemic issue rather than an identical repeat.

No PR diff was provided for this run, so no relatedness judgment is given.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIPortConfigRace

##### Failure

```

Told to stop trying after 9.625s.
Stop waiting for: multiswitch-ni is ONLINE with 2 assigned adapters
Network instance is in error state
networkID:"a65235cf-e0e8-4b80-85c1-1ba3b151ebdc"  networkVersion:"1"  instType:1  displayname:"multiswitch-ni"  bridgeNum:1  networkErr:{description:"failed to select ports for network instance a65235cf-e0e8-4b80-85c1-1ba3b151ebdc: no port is matching label 'multiswitch-ports'"  timestamp:{seconds:1795229207  nanos:409692795}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500
```

##### Claude's conclusion

I have enough evidence now, confirming the same convergence race pattern and timing as previously documented.

###### Root cause

This is the same transient port-selection/convergence race the test's name describes, not a real misconfiguration — live `evetest eve config` confirms `ethernet1`/`ethernet2` are correctly labeled `multiswitch-ports`. Device logs (`evetest eve logs`) show zedrouter raised `no port is matching label 'multiswitch-ports'` at **02:46:47.409**, right in the middle of a DPC port-config churn: nim's DPC verification for the new port config was still in `DPC_ASYNC_WAIT`/`DPC_IPDNS_WAIT` until **02:46:46.564**, and zedrouter's port-selection ran in the gap before eth1/eth2 picked up their bridge association. The NI only flipped to `Activated network instance ... (multiswitch-ni)` at **02:46:51.863** — about 4.5s after the error — and currently (post-failure, paused state) the live `NetworkInstanceStatus` for `multiswitch-ni` shows `Ports: ["ethernet1","ethernet2"]` with no outstanding error, i.e. it did converge, just not within the test's wait window (`Told to stop trying after 9.625s`).

This shares the exact same root cause as the 2026-11-18 run #24 occurrence recorded in the ledger (identical error string, identical `BridgeIfInstanceID:0`/DPC-retry mechanism, same eventual self-resolution) — so this is a known, recurring issue for `TestSwitchNetworkInstanceSuite/TestSwitchNIPortConfigRace`, first seen 2026-11-18, not present in the 11-19 or 11-20 runs, and now recurring today. The test's timeout appears too tight relative to the DPC/bridge convergence time actually observed on this hardware, rather than an EVE regression.

### TestUpgradeSuite: failure analysis

#### TestThreeNodesUpgrade

##### Failure

```

Timed out after 905.090s.
The function passed to Eventually failed at /evetest/tests/upgrade/cluster_upgrade_test.go:191 with:
Unexpected error:
    <*fmt.wrapError | 0x783e28a18e0>: 
    unable to reach app "ade0f5b0-290b-4d30-9318-b31e56dfb538" SSH on device "edge-dev1": no reachable endpoint among [172.20.20.226:2222]
    {
        msg: "unable to reach app \"ade0f5b0-290b-4d30-9318-b31e56dfb538\" SSH on device \"edge-dev1\": no reachable endpoint among [172.20.20.226:2222]",
        err: <*errors.errorString | 0x783e22a69f0>{
            s: "no reachable endpoint among [172.20.20.226:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

Live evidence shows the app itself is healthy, just not where the test is looking for it. `kubectl get vmi,vm,vmirs -n eve-kube-app` on the paused cluster shows `upgrade-app-ade0f-0` is `Running`/`Ready` on **edge-dev2**, not edge-dev1. Kubernetes events explain why: edge-dev1 was the last node upgraded in this rolling-upgrade test — it went `NodeNotReady` around 02:02 while being cordoned/drained and rebooted for the baseos upgrade (per `pkg/pillar/docs/zedkube.md`'s documented drain flow), the VMIRS evicted the old pod (`...msmcw`, originally on edge-dev1) via `TaintManagerEviction`, and created a replacement VMI (`...f2fxg`) that landed on edge-dev2 instead. `evetest eve app-info` on edge-dev1 confirms this: it shows the app transiting RUNNING→BOOTING (with `dial tcp 127.0.0.1:6443: connect: connection refused` while edge-dev1's local apiserver was still coming up) and finally settling into `state:INITIAL` once edge-dev1 stopped hosting it at all — there is no Service/Endpoints object routing cross-node, so the test's fixed SSH target `edge-dev1:172.20.20.226:2222` (`cluster_upgrade_test.go:191`) genuinely had nothing listening there for the full 905s wait, even though the app is fine on edge-dev2.

This doesn't match either of the last two `TestThreeNodesUpgrade` ledger entries (2026-11-19's k3s single-node-bootstrap race, 2026-11-20's Proxmox `qmcreate` lock timeout) — those were different mechanisms — so this exact failure signature is new for this test. However, it closely matches a *known class* of test-harness bug already documented twice in the ledger (2026-11-15 and a later recurrence) for a different test (`dnidbackup_test.go`'s `FindDeviceHostingApp`): the harness resolving/polling a fixed or stale device instead of the node currently hosting a migrated workload, rather than a pillar/EVE defect. Given the app's own designated-node migration here looks like expected drain/reschedule behavior, this looks like the same class of harness gap now surfacing in `cluster_upgrade_test.go`, rather than a new product bug — though I can't confirm the exact harness code path since `cluster_upgrade_test.go` lives in the evetest repo, not this checkout.

## [2026-11-20 -- 0.0.0-17.0-stable-dc1e7b55 (run #28)](https://github.com/lf-edge/eve/actions/runs/44657616698)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/28/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x3db69adac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x3db69ad954a0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

This confirms the exact same signature: the final `RUNNING` state has `assignedAdapters:{name:"ethernet1"...}` correctly reported but `network:` only ever lists the 4 virtual VIFs (vif0, newvif1, newvif2, newvif3) — `ethernet1` never appears there, matching the len:4 the test is stuck polling at. No PR diff was provided for this run, so no relatedness judgment is needed.

**Root cause:** Live `evetest eve app-info passthrough-app` shows `passthrough-app` reach `state:RUNNING` with `assignedAdapters:{name:"ethernet1", members:"eth1"}` correctly populated, but its `network:` list only ever contains the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`) — `ethernet1` is never added — exactly the len:4 the `Eventually` at `nicchange_test.go:177` is stuck waiting to become len:5. In pillar, `zedagent`'s app-info/metrics publisher builds `ZInfoApp.Network` solely from the app's virtual interface list, never merging the passthrough (`IoAdapterList`) adapters. The fix for this is commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), which exists on master but `git merge-base --is-ancestor` confirms is **not** present on `17.0-stable` (current HEAD `dc1e7b55f`). Per the ledger, this exact failure (same test, same root cause) was already recorded on 2026-11-17, 2026-11-18, and again 2026-11-19 — this is the fourth consecutive night reproducing the same known, unfixed backport gap, not a new issue.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x3db69adac830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x3db69ad954a0>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Confirmed live: after `ethernet1` is passed through (`assignedAdapters:{name:"ethernet1"...}`) and the app reaches `state:RUNNING`, `network:` only ever lists `vif0` — never `ethernet1` — exactly the `len:1` stuck against the expected `len:2`.

Root cause: this is the identical bug already identified for `TestNetworkAdapterPassthrough` earlier in this run — `zedagent`'s app-info publisher builds `ZInfoApp.Network` only from the app's virtual VIFs and never merges passthrough (`IoAdapterList`) adapters, so any passthrough NIC is permanently missing from `ZInfoApp.Network` regardless of how many virtual NICs are also present. The fix, commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), is on master but not yet backported to `17.0-stable` (current HEAD `dc1e7b55f`). Per the ledger this exact passthrough-reporting gap has already recurred on 2026-11-17, 2026-11-18, and 2026-11-19 (previously manifesting via `TestNetworkAdapterPassthrough`); this is the same known, unfixed backport gap now also tripping its sibling test `TestNetworkAdapterPassthroughChange` on the same nightly run.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"CLB84UR8" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/status"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd14"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd6"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/vault"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd11"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd2"} storageList:{device:"nbd13"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"} storageList:{device:"nbd4"} storageList:{device:"nbd9"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd8"} storageList:{device:"nbd0"} storageList:{device:"nbd12"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist/patchEnvelopesCache"} bootTime:{seconds:1795141324} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-dc1e7b55-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"6cb2405e-9ec0-44ba-83ec-140fa2e6b6f2" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dc1e7b55-kvm-amd64 at 2026-11-20T02:21:22.345753909Z\n" lastRebootTime:{seconds:1795141282 nanos:341995318} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795141467 nanos:609652795} lastFailed:{seconds:1795141484 nanos:362337214} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795141484 nanos:362240054} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"5ddf5a9d-6e59-4a0d-98ed-2a8c87f7fc0d" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795141467 nanos:609652795}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795141252 nanos:222475582} lastFailed:{seconds:1795141499 nanos:456275793} lastSucceeded:{seconds:1795141388 nanos:899831043} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795141501 nanos:803640472} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"5ddf5a9d-6e59-4a0d-98ed-2a8c87f7fc0d" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795141252 nanos:222475582}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795141501 nanos:803640169} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795141347 nanos:76179805} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"4Y\x86AP\xa4\x0f\x11\xf5\x12\xf2\xd79\xb06\xa6\x87\xb7\x8eZ\xaf\xbf<\xd7B\x8f\x96^\xf2\x99\x1c\r"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the identical DPC-fallback oscillation already documented in the ledger: the new DPC entry (`TimePriority 02:24:27`, `PNAC.Enabled:false` — the disable/VLAN-move step for cycle 1) never succeeds (`LastSucceeded: 0001-01-01`), permanently failing with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" because it can't reach the controller from the pre-auth VLAN. Meanwhile the stale prior DPC (`TimePriority 02:20:52`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`) remains `CurrentIndex:1` (active, last succeeded 02:23:08) because `dpcmanager` falls back to it when the new disable config fails — and that fallback config itself now fails PNAC with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" (matching the device status report), since the enrolled cert was already removed per the test's cycle 1. The live interface (`eth0`) is still on `172.20.10.123`, the authenticated VLAN, confirming the port never actually moved — exactly the simultaneous "PNAC disabled + pre-auth VLAN" condition the test polls for, hence the 300s timeout.

This is a known, recurring issue per `live-ledger.md`: the same PNAC-disable/DPC-fallback oscillation first appeared 2026-11-17 (`TestPNACWithProxy`, run #22) and repeated 2026-11-18 and 2026-11-19 (run #24, #26) for both `TestPNACWithoutProxy` and `TestPNACWithProxy`, with the identical failure signature each time. Tonight's failure is the same mechanism reproducing again, not a new regression. No PR diff was provided for this run.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"QSXBCBGJ" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd6"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-1.dat"} storageList:{device:"nbd15"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/config" total:5} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"} storageList:{device:"nbd13"} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"vda" total:65536} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd11"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd8"} storageList:{device:"nbd12"} storageList:{device:"nbd2"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd0"} storageList:{device:"nbd5"} bootTime:{seconds:1795143580} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-dc1e7b55-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"5e1e3c19-f344-4ab6-80b3-77678c625ab0" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-dc1e7b55-kvm-amd64 at 2026-11-20T02:58:57.693101442Z\n" lastRebootTime:{seconds:1795143537 nanos:680535846} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795144007 nanos:801621656} lastFailed:{seconds:1795144023 nanos:553619274} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795144023 nanos:553493231} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c507a589-d22f-485e-8359-c2e457d3c7b9" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795144007 nanos:801621656}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795143507 nanos:943530356} lastFailed:{seconds:1795144038 nanos:624522001} lastSucceeded:{seconds:1795143951 nanos:37184343} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795144040 nanos:960961952} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"c507a589-d22f-485e-8359-c2e457d3c7b9" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795143507 nanos:943530356}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795144040 nanos:960961747} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795143611 nanos:849866203} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"4Y\x86AP\xa4\x0f\x11\xf5\x12\xf2\xd79\xb06\xa6\x87\xb7\x8eZ\xaf\xbf<\xd7B\x8f\x96^\xf2\x99\x1c\r"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

This confirms the exact same DPC-fallback oscillation mechanism identified earlier in this run.

**Root cause:** Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the new DPC entry (`TimePriority 03:06:47`, `PNAC.Enabled:false` — cycle 1's disable/VLAN-move step) has `LastSucceeded: 0001-01-01` (never succeeded), failing with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" because it can't reach the controller from the pre-auth VLAN. `dpcmanager` therefore falls back to the stale prior DPC (`TimePriority 02:58:27`, `CurrentIndex:1`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which itself fails PNAC with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" since the enrolled cert was already removed earlier in the test cycle. The device's live `eth0` IP (`172.20.10.123`) confirms the port never actually moved to the pre-auth VLAN.

This is identical to the `TestPNACWithoutProxy` failure already diagnosed earlier in this same run (recorded in `live-investigation.md`) — same device image, same mechanism, same signature. Per `live-ledger.md`, this is a known, recurring issue in the PNAC-disable/DPC-fallback interaction, first observed 2026-11-17 (`TestPNACWithProxy`, run #22) and repeating 2026-11-18 and 2026-11-19 (run #24, #26) for both test variants. Tonight's failure (now the second instance in this run, third+ occurrence overall) is the same bug reproducing again, not a new regression.
#### TestDeviceIPv6Connectivity

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: DPC LastSucceeded has advanced
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"0C6LAZ4R" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"[fd23:131b:6500::1]:53"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd6"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/hostfs" total:279} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/config" total:5} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/log"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd2"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd7"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/status"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd3"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/netdump"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd15"} storageList:{device:"nbd14"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} bootTime:{seconds:1795148169} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-dc1e7b55-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"a9250306-2079-4e85-81ab-82ca1209359d" lastRebootReason:"NORMAL: First boot of device - at 2026-11-20T04:16:46.703261645Z" lastRebootTime:{seconds:1795148206 nanos:703261645} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1795148285 nanos:494835081} lastSucceeded:{seconds:1795148289 nanos:277035309} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"fd3f:89fd:78c5::/64" proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"fd3f:89fd:78c5:0:e73d:f953:f42f:7432" IPAddrs:"fe80::e29:d021:ffd1:13d7" defaultRouters:"fe80::445c:d8ff:feed:a6f2" dns:{DNSservers:"fd23:131b:6500::1"} up:true err:{timestamp:{seconds:1795148289 nanos:276550925}} usage:PhyIoUsageMgmtAndApps networkUUID:"9f4c0822-5f7e-4ef4-9e61-12d75ebbfe93" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795148285 nanos:494835081}} pnac_status:{}}}} HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795148272 nanos:223325142} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"4Y\x86AP\xa4\x0f\x11\xf5\x12\xf2\xd79\xb06\xa6\x87\xb7\x8eZ\xaf\xbf<\xd7B\x8f\x96^\xf2\x99\x1c\r"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1795148282 nanos:50305536} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

No prior mention in the ledger — this is a new failure signature, not previously recorded.

**Root cause:** `TestDeviceIPv6Connectivity` captures `firstSucceeded` from the DPC's `LastSucceeded` timestamp (04:18:09, confirmed in the embedded device-info and in `nim` logs — `DPC verify: DPC passed network test` for the `zedagent` DPC) and then waits up to exactly 5 minutes for it to advance. Live inspection after the pause shows `/persist/status/nim/DevicePortConfigList/global.json` now reports `LastSucceeded: 2026-11-20T04:23:09Z` — i.e. the next periodic connectivity probe did fire and succeed, but exactly 300s later, which is NIM's default `NetworkTestInterval` (`pkg/pillar/types/global.go:1226`, 5 minutes). The test's own `Eventually` budget (`timeout := 5 * time.Minute` in `evetest/tests/networking/ipv6_test.go:166`) is identical to that production retest cadence, so any normal scheduling/propagation jitter is enough for the real advance to land a moment after the test gives up — exactly what happened here (timed out at 300.001s while the device's actual next success landed at the ~300s mark). This looks like an inherent test-timing race rather than a device/networking regression, since the device itself is healthy (IPv6 connectivity, DNS, and controller reachability all working, confirmed live).

This is unrelated to the `TestPNACWithoutProxy`/`TestPNACWithProxy` failures already diagnosed earlier in this run (those are a DPC-fallback/SCEP oscillation bug, not a timeout-vs-retest-interval race) and does not appear in `live-ledger.md`, so this is a new failure signature, not a previously known recurring issue — though the underlying race (test timeout == production retest interval) is likely to recur intermittently going forward unless the test's timeout is lengthened or decoupled from `NetworkTestInterval`.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```

vm2 did not fail back to its own designated node edge-dev3
Expected
    <string>: edge-dev1
to equal
    <string>: edge-dev3
```

##### Claude's conclusion

###### Root cause

Live evidence shows the cluster is actually healthy right now: `kubectl get vmi,vmirs,pods -n eve-kube-app` confirms `vm2` is genuinely `Running`/`Ready` on **edge-dev3** (its correct designated node, VMI only ~69s old at investigation time). The failure is driven by a stale/erroneous status cached on **edge-dev1**: `app-info` for vm2 there shows its last published state is `RUNNING` (bootTime ~03:08:18) carrying an `appErr` of `"New volumeRefConfig ... not allowed unless purged"`. Live `zedmanager`/`domainmgr` logs on edge-dev1 explain this directly — at 03:07:49 edge-dev1 raced to locally reactivate vm2 (creating `VirtualMachineInstanceReplicaSet vm2-d56ef-1` with `nodeName:edge-dev1`) concurrently with edge-dev3 reclaiming the app, hit a volume-ownership conflict, and never corrected that cached status because once `zedkube` on edge-dev1 settled on `IsDNidNode=false ScheduledOnThisNode=false` (confirmed happening live at 03:13:26), `publishAppInstanceStatus` is permanently "suppressed" there, freezing the stale erroneous `RUNNING` snapshot.

This exact assertion (`"vm2 did not fail back to its own designated node ... edge-dev1 vs edge-dev3"`) appeared once before in the ledger, on **2026-11-15 (run #19)** — four days before any other recurrence — and was diagnosed there as a test-harness gap: the final placement check reads per-device cached `AppInstanceStatus` and can pick a stale snapshot from the wrong device (`FindDeviceHostingApp` without `excludeDevNames`) instead of waiting for the currently-hosting node's fresh status. Today's failure shares that same harness-visible symptom, so it is a recurring/known issue, though the live device-side evidence here also shows a genuine backup-DNID race (a conflicting local reactivation attempt with a volume ownership error) that wasn't documented in the 2026-11-15 write-up, so it may be a deeper variant rather than an identical repeat. This run's other suite member, `TestVMIRSStrandedReplicasRecovery`, passed (empty artifact dir) and is unrelated. No PR diff was supplied for this investigation.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

###### Root cause

This is the same recurring `zedkube`/`zedmanager` failover-detection deadlock already tracked in the ledger for `TestNodeClusterResilienceSuite/TestVMAppPurgeDuringFailover`, now confirmed live for a 4th time. Per the harness log, `edge-dev1` (the original DNID node, app `failover-purge-app` / `cce76ad7-ddf1-4879-b55e-480fd3509c6c`) was powered off at 03:32:09 to force failover, the app failed over to `edge-dev3` at 03:39:45, and a purge was issued immediately after — then the test waited 900s for exactly one VMIRS and found none. Live inspection on `edge-dev3` confirms `kubectl get vmirs,vmi,pods -n eve-kube-app` shows **zero** objects (the namespace has nothing), and `zedbox` logs there show the same permanent-suppression loop seen before: `zedkube.checkAppsStatus` repeating `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `zedmanager.getKubeAppActivateStatus` logging `onTheDevice false` continuously from shortly after the purge through the present (still looping at 03:56, well past the 03:54:45 pause), and `publishAppInstanceStatus` permanently "suppressed" — so no new-generation domain config is ever handed to `domainmgr` and no VMIRS of any generation is created.

This shares the exact same root cause as the earlier `TestVMAppPurgeDuringFailover` failure already analyzed in this run's `live-investigation.md` (the "zero VMIRS" variant, not the "stale generation-0 survives" variant) — same deadlock mechanism, different device names only (`edge-dev2`→`edge-dev3` this time). It is **not** related to this run's `TestDNIDandBackupDNID` failure (that was a test-harness stale-cache read on a healthy backend).

Per `live-ledger.md`, this is a known/recurring issue: first seen 2026-11-15 (run #19), then 2026-11-17 (run #22), 2026-11-18 (run #23), and now 2026-11-20 — four separate nightly occurrences of this same `checkAppsFailover`/suppressed-`publishAppInstanceStatus` deadlock, always in this same test. No PR diff was supplied for this investigation.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 306.789s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: 
Unexpected error:
    <*fmt.wrapError | 0x27313c1a21e0>: 
    unable to reach app "c132e97d-25fa-4b90-b713-502bda2ac8fc" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"c132e97d-25fa-4b90-b713-502bda2ac8fc\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x27313b80f240>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

Confirmed, same code path as before.

**Root cause:** After the device reboot completed and came back online at 02:49:16, `zedmanager`'s `checkLowPriorityApps` ran before `/persist/vault/active-app-instance-config/` existed (02:49:12.268: `"failed to load active app instance UUIDs: ... no such file or directory"`), so it marked the single app `vtpm-identity` as a "low priority app" even though it's the only/active app. Since `activeMap` contains only itself, `runningCount >= len(activeMap)` can never be satisfied self-referentially, so the only way out is the hardcoded `waitForAppsToStartTimeout = 5 * time.Minute` fallback (`pkg/pillar/cmd/zedmanager/zedmanager.go:41,702`). The app's domain is consequently not started until 02:54:17 — exactly 5:01 after the device reported online — which lands 2 seconds past the test's 306.789s `Eventually` budget, so the SSH port-forward to `172.20.20.123:2222` genuinely had no reachable endpoint during the whole wait.

This is the identical mechanism (same code, same gating logic, same ~5-minute gap) documented in this ledger for **2026-11-18, run #24**, on the same `TestAppVTPMIdentitySurvivesReboots` test — so this is a known, recurring issue, now confirmed on its second occurrence (2026-11-18 → 2026-11-20), not a new bug. No other failure in tonight's run shares this root cause (it's the sole failure in `TestSecuritySuite`). No PR diff was provided for this investigation, so no relatedness verdict is given.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup device "edge-dev" for installation: failed to upload disk image "/root/.evetest/images/eve-64f61083-edge-dev/disk.qcow2" to storage "local": Post "https://10.208.13.184:8006/api2/json/nodes/farfalle/storage/local/upload": write tcp 10.208.13.250:44942->10.208.13.184:8006: write: broken pipe
```

##### Claude's conclusion

###### Root cause

Live evidence confirms the EVE device was never created: `evetest eve info` returns "no EVE devices are currently onboarded" and `evetest sdn status` returns "SDN client is not initialized" — teardown had already run after the failure, consistent with the `gotest.json` trace showing the Proxmox VM (`qmcreate`) for device `edge-dev` was never even issued because the disk-image upload step failed first.

From `gotest.json`: the broker made 3 attempts to upload `disk.qcow2` to Proxmox node `farfalle`'s `local` storage via `https://10.208.13.184:8006/api2/json/nodes/farfalle/storage/local/upload` — attempt 1 failed with `unexpected end of JSON input`, attempts 2 and 3 both failed with `write: broken pipe` from the test runner (`10.208.13.250`) to the Proxmox API host (`10.208.13.184:8006`). This is a connection being dropped mid-upload by (or on the path to) the Proxmox API endpoint, not an EVE/pillar code path — no EVE image ever booted, so there's no zedbox/pillar state to inspect.

This isn't the same failure as any earlier entry in this run (only one suite failure this run). Per the ledger, the `farfalle` Proxmox host has a recurring history of host-side provisioning instability — a `qmcreate` storage-lock timeout (`can't lock file '.../pve-storage-farfalle-pve-zfs-pool'`) and a `"no worker upid"` task-spawn failure, both logged as Proxmox-host resource-contention issues rather than EVE defects. Today's failure is a new specific symptom (broken pipe/truncated JSON during disk upload) of that same broader class — infrastructure instability on the `farfalle` Proxmox host/network path — but this exact error text doesn't appear verbatim in the ledger, so it's a first occurrence of this particular symptom rather than a tracked recurring one.

No PR diff was supplied for this investigation, so no relatedness judgment is given.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.020383144s (excluding download) waiting for app "0533c808-24c0-44d5-b1ff-5eb06031613f" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: HALTING)
```

##### Claude's conclusion

Still stuck in HALTING ~9 minutes later, same as at test-timeout time. This confirms the app is genuinely stalled, not just slow to retry within the window.

I now have enough evidence to write the conclusion.

**Root cause:** The upgrade-test-app got stuck because, during the post-baseos-upgrade reboot, kubevirt's `virt-api` pod was mid-restart (it shows `RESTARTS: 1/2/3 (11m ago)` on all kubevirt control-plane pods, matching the reboot timing) when domainmgr tried to recreate the VMIRS for the app's new boot — the webhook call `POST https://virt-api.kubevirt.svc:443/virtualmachinereplicaset-validate` hit `connect: connection refused` because the `virt-api` ClusterIP (`10.43.246.147`) had no healthy backend at that instant, driving the app into `HALTING` at 03:06:53 UTC. Unlike last night's occurrence of this exact failure, the app never recovered: `virt-api` is now `1/1 Running` and its service has a healthy endpoint again, yet `upgrade-test-app` is still stuck in `HALTING` (confirmed ~9 minutes after the error, same as at test-timeout) with `kubectl get vmi,vm,vmirs` returning "No resources found" — so whatever retry path handles this webhook failure isn't re-driving the VMIRS/VMI creation even though the webhook is reachable again.

This is the same test (`TestEVEUpgradeKubevirtToKubevirt`), the same failure signature (`HALTING` after the 10-minute `RUNNING`-wait timeout), and the same underlying mechanism (kubevirt `virt-api` webhook unreachable right after the post-upgrade reboot) documented in last night's ledger entry (2026-11-19, run #26) — this is a recurring, known issue, first seen 2026-11-19, and it reproduced again tonight. The one difference from last night is that in that prior run the app eventually recovered to `RUNNING` ~2 minutes after the timeout, whereas tonight it remains stuck even longer after — consistent with the same root cause but a slightly worse/stalled recovery this time.
#### TestThreeNodesUpgrade

##### Failure

```
Failed to setup devices [edge-dev1 edge-dev2 edge-dev3]: rpc error: code = Unknown desc = failed to setup device "edge-dev3" for installation: failed waiting for VM 108 creation: task failed on Proxmox: unable to create VM 108 - cannot import from 'local:import/ev-eve-64f61083-edge-dev3-1.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:003E5DC1:83151573:6AFFBBDA:qmcreate:108:root@pam:)
```

##### Claude's conclusion

This confirms the pattern: three VM creations (edge-dev1/2/3) were kicked off nearly simultaneously at 03:17:34, and the one for `edge-dev3` (VM 108, `qmcreate`) failed because it couldn't acquire the `pve-storage-farfalle-pve-zfs-pool` lock within Proxmox's internal timeout — concurrent disk imports contending for the same ZFS pool lock on the `farfalle` host, before EVE ever booted (`evetest eve info`/`sdn status` confirm no device/SDN state exists, consistent with teardown having already run post-failure).

**Root cause:** This is a Proxmox host-side resource-contention failure, not an EVE/pillar defect — `edge-dev3`'s `qmcreate:108` disk import timed out waiting for the `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` lock while `edge-dev1`/`edge-dev2`'s installers were concurrently running on the same host, exactly the kind of multi-VM provisioning race the ledger has seen before. This does not share a root cause with the earlier `TestEVEUpgradeKVMtoKVM`/`TestEVEUpgradeKubevirtToKubevirt` failures already investigated in this run (those were an upload broken-pipe and a kubevirt webhook stall, respectively) — this is a distinct, third failure in the same run. Per the ledger, this is a known/recurring issue class on the `farfalle` host: the identical lock file and error text (`can't lock file '.../pve-storage-farfalle-pve-zfs-pool' - got timeout`) was seen on 2026-11-17 for `TestPcibackErrorSuite/TestReportWarningsOnly`, and a related `"no worker upid - start worker failed"` Proxmox task-spawn failure under similarly concurrent multi-VM creation was seen in an earlier `TestNodeClusterSuite` entry — both pointing to `farfalle` struggling with concurrent `qmcreate`/storage-import operations, a recurring theme rather than a new bug. No PR diff was supplied, so no relatedness judgment is given.

## [2026-11-19 -- 0.0.0-17.0-stable-53602206 (run #26)](https://github.com/lf-edge/eve/actions/runs/44441046705)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/26/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x385eb38e6830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x385eb38d2d20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

This matches the live evidence perfectly: the final app-info entry shows `state:RUNNING` with `assignedAdapters:{name:"ethernet1"...}` but the `network:` list only has 4 entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — never `ethernet1` — exactly the gap the test's `Eventually` is waiting on.

**Root cause:** Live `evetest eve app-info passthrough-app` on the paused device shows the app settles into `RUNNING` with `assignedAdapters` correctly reporting passthrough adapter `ethernet1` (member `eth1`), but the `network:` list only ever contains the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`) — it never includes `ethernet1` — so the test's `Eventually` at `nicchange_test.go:177` polling for 5 network entries times out after 180s. In pillar, `pkg/pillar/cmd/zedagent/handlemetrics.go` builds `ZInfoApp.Network` solely from `aiStatus.GetAppInterfaceList()` (virtual VIFs), never merging `aiStatus.IoAdapterList` (passthrough adapters). This is a **known, recurring issue**: the fix exists on master as commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics"), but `git merge-base --is-ancestor 979ea453c HEAD` confirms it's still not backported to `17.0-stable` (current HEAD `53602206a`). Per the ledger, this exact failure (same test, same root cause) was already documented on 2026-11-17 and again on 2026-11-18 — today's is the third consecutive night reproducing the same unfixed backport gap, not a new bug.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x385eb38e6830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x385eb38d2d20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Live evidence confirms it: the app settles into `RUNNING` with `assignedAdapters:{name:"ethernet1"...}` correctly reported, but `network:` only ever contains the single `vif0` entry (len:1), never `ethernet1` — exactly the gap the test's `Eventually` (expecting len:2) times out on.

**Root cause:** This is the same missing-backport bug already recorded earlier in this run's `live-investigation.md` for `TestNetworkAdapterPassthrough`: `pkg/pillar/cmd/zedagent/handlemetrics.go`'s `PublishAppInfoToZedCloud` builds `ZInfoApp.Network` only from `aiStatus.GetAppInterfaceList()` (virtual VIFs), with no merge of `IoAdapterList` passthrough adapters, so a directly-assigned NIC like `ethernet1` never appears in the `network:` list even though it correctly shows under `assignedAdapters`. The fix exists on master as commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") but is not backported to `17.0-stable` (HEAD `53602206a`). Per the ledger, this exact `TestNetworkAdapterPassthroughChange` failure (len:1→2) was already seen on 2026-11-18, tracing back to 2026-11-15 when the restored NIC-change tests first exposed this backport gap — this is a third+ consecutive recurrence of a known, unfixed issue, not a new bug.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"ZQWHYESO" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd6"} storageList:{mountPath:"/config" total:5} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"nbd14"} storageList:{mountPath:"/" total:3898} storageList:{device:"nbd5"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd0"} storageList:{device:"nbd12"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd1"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/hostfs" total:279} storageList:{device:"nbd3"} storageList:{device:"nbd2"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/nettrace"} bootTime:{seconds:1795054619} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-53602206-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"433cff5c-4f09-4655-8cc4-3d27ec8b42fd" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-53602206-kvm-amd64 at 2026-11-19T02:16:15.348347076Z\n" lastRebootTime:{seconds:1795054575 nanos:389351881} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795054786 nanos:528321580} lastFailed:{seconds:1795054806 nanos:343824908} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795054806 nanos:343656425} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"2769b9ad-0fd2-4204-a2b5-5ab45e0d5e36" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795054786 nanos:528321580}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795054545 nanos:593324114} lastFailed:{seconds:1795054822 nanos:144778910} lastSucceeded:{seconds:1795054699 nanos:489249653} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795054825 nanos:341502973} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"2769b9ad-0fd2-4204-a2b5-5ab45e0d5e36" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795054545 nanos:593324114}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795054825 nanos:341502749} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795054662 nanos:124757415} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"L\xefO\x14b\r\xacn\xcct\xbd\x18\xc1\xb2*\x04r\x81h\xa9\x14\xc6n\xc4G\x9e\x15\xc2\xf3\xf7\"\xba"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

Live evidence confirms it exactly: both DPC entries are marked `DPC_FAIL_WITH_IPANDDNS` and `getNextTestableDPCIndex` finds "nothing testable", so `dpcmanager` is permanently wedged with `CurrentIndex:1` pointing at the stale PNAC-enabled DPC whose SCEP cert was already removed. The interface physically moved to the pre-auth VLAN (`172.20.10.123`) but the DPC state the test polls for (PNAC disabled + pre-auth VLAN together) can never be reported since that DPC entry never succeeds.

###### Root cause

This is the identical DPC-fallback oscillation bug already analyzed earlier in this same run and in prior nightlies: the new DPC entry (submitted 02:19:46, `PNAC.Enabled:false`) only ever reaches the authenticated VLAN (`src IP 172.20.20.123`) and times out reaching `adam.evetest`, so it's marked `DPC_FAIL_WITH_IPANDDNS` and never succeeds; `dpcmanager` falls back to `CurrentIndex:1`, the prior DPC which still has `PNAC.Enabled:true, CertEnrollmentProfileName:"new-scep-profile"` — but that one now fails too, since the SCEP cert was already stripped per the test's cycle-1 action ("No certificate enrollment status found for SCEP profile"). `nim` logs show both DPCs as `DPC_FAIL_WITH_IPANDDNS` and `getNextTestableDPCIndex` reporting "nothing testable," so the device is permanently wedged between two broken configs even though `eth0` has physically settled on the pre-auth VLAN (`172.20.10.123`).

Per the ledger, this is a known, recurring issue in the PNAC-disable/DPC-fallback interaction, first observed 2026-11-17 (`TestPNACWithProxy`, run #22) and repeating 2026-11-18 for both `TestPNACWithoutProxy` and `TestPNACWithProxy` (run #24) with the exact same signature. Today's failure is the same mechanism reproducing again, not a new bug.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"1DE1VVBG" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd5"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd11"} storageList:{device:"nbd1"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd8"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd6"} storageList:{device:"vda" total:65536} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"nbd2"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/" total:3898} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd13"} storageList:{device:"nbd12"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} bootTime:{seconds:1795057017} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-53602206-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"d0b89cbe-ecda-4d25-b036-0ac564162e75" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-53602206-kvm-amd64 at 2026-11-19T02:56:12.321973412Z\n" lastRebootTime:{seconds:1795056972 nanos:467341940} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1795057122 nanos:246519860} lastFailed:{seconds:1795057138 nanos:552938455} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1795057138 nanos:552486773} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"5c03bb3a-f566-4e07-bff3-752d53f3da99" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795057122 nanos:246519860}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1795056942 nanos:401136539} lastFailed:{seconds:1795057154 nanos:487641418} lastSucceeded:{seconds:1795057088 nanos:550708919} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795057157 nanos:595672988} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"5c03bb3a-f566-4e07-bff3-752d53f3da99" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1795056942 nanos:401136539}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1795057157 nanos:595672520} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795057057 nanos:842241368} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"L\xefO\x14b\r\xacn\xcct\xbd\x18\xc1\xb2*\x04r\x81h\xa9\x14\xc6n\xc4G\x9e\x15\xc2\xf3\xf7\"\xba"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

This confirms it exactly. Both DPC entries on the device (index 0 — new PNAC-disabled config, and index 1 — the old PNAC-enabled config whose SCEP cert was already stripped) are stuck in `DPC_FAIL_WITH_IPANDDNS`, and `getNextTestableDPCIndex`/`restartVerify` logs repeatedly report `current index 1 new -1` / `DPC verify: nothing testable` — so `dpcmanager` is permanently wedged and can never report the combined "PNAC disabled + pre-auth VLAN" state the test polls for, even though `eth0` has physically moved to the pre-auth VLAN (`172.20.10.123`).

This is the exact same DPC-fallback oscillation bug already diagnosed for `TestPNACWithoutProxy` earlier in this same run (same suite, same device image `53602206`, identical log signature). Per the ledger it's a known, recurring issue first seen 2026-11-17 (`TestPNACWithProxy`, run #22) and repeating on 2026-11-18 (run #24) for both `TestPNACWithoutProxy` and `TestPNACWithProxy` — today's failure is the same mechanism reproducing again, not a new regression.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms the exact same deadlock mechanism documented in the ledger: permanently stuck `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `onTheDevice false`, and `publishAppInstanceStatus` permanently "suppressed" on edge-dev2, continuing steadily from well before through well after (and still ongoing at 04:31, past the test's 900s timeout). This is the identical `zedkube`/`zedmanager` failover-detection mechanism recorded in the ledger.

I have sufficient evidence to write the root cause now.

**Root cause:** This is the same known `zedkube`/`zedmanager` failover-detection deadlock documented in the ledger, first seen 2026-11-15 (run #19) and recurring on 2026-11-17 (#22) and 2026-11-18 (#23) — today makes four consecutive nightly occurrences. After `edge-dev1` (the original DNID node) was powered off at 04:06:10 and went `SUSPECT` at 04:11:16, the app correctly failed over and briefly ran on `edge-dev2` (confirmed via `app-info`: `RUNNING`/`cluster_app_running:true` at 04:13:52), but the purge was issued at 04:13:59, right as/after that transition. Live logs on edge-dev2 show `zedkube.checkAppsStatus` and `zedmanager.getKubeAppActivateStatus`/`publishAppInstanceStatus` permanently stuck at `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `onTheDevice false`, with `publishAppInstanceStatus` continuously "suppressed" from before the test's checkpoint through now (04:31, well past the 900s timeout) — identical to the 2026-11-15/17/18 signature. `kubectl get vmirs,vmi,pods -n eve-kube-app` on all three devices confirms zero objects exist for the app, matching the "found []" variant from the 2026-11-15 entry exactly (as opposed to the "stale generation" variant from other nights). This is a recurring, known issue, not a new bug, and no PR diff was supplied for this investigation.

### TestNodeClusterSuite: failure analysis

#### TestMgmtProxy

##### Failure

```
Timed out waiting for app "c6953e4a-31cd-450a-9c25-d5e1a76676b0" to be scheduled in cluster "mgmtproxy-test-cluster"
```

##### Claude's conclusion

Root cause found with strong live/log evidence.

**Root cause:** The app (`mgmtproxy-test-app`, UUID `c6953e4a…`) never got scheduled because its root volume never left `CREATING_VOLUME` on the designated node (`edge-dev1`) — confirmed live via `VolumeStatus`/`AppInstanceStatus` (`State:109`, `SubState:2`=`PrepareDone`, no error) and `zedkube`'s `ENClusterAppStatus` reporting `AppKubeStatus:NotInCluster` (no pod ever created, no `DomainConfig` ever published). Pillar logs pinpoint the moment it broke: at 03:03:51 volumemgr's async create-worker ran `virtctl image-upload` against the CDI uploadproxy (`RolloutDiskToPVC`), and at 03:04:20 that call exhausted its 10 internal retries and failed with `unexpected return value 503` (the uploadproxy wasn't yet routable to the freshly-created upload pod). The underlying CDI upload pod it had spawned kept running independently in the cluster and actually completed successfully a little later (~03:04:49, confirmed by the `cdi-upload-…` pod's k8s events and the PVC's `cdi.kubevirt.io` annotations all showing `Upload Complete`/`Succeeded`), but volumemgr never logged picking up a corresponding `VolumeWorkResult` (error or success) afterward — the volume was simply left parked in `CREATING_VOLUME/PrepareDone` with no error and nothing to re-drive it, so the 15-minute scheduling wait in `WaitUntilAppIsRunning`/`FindDeviceHostingApp` (edgecluster.go:305) timed out. CPU/iowait on the node was normal (not resource starvation like the `TestVaultZvolTrimReclaimsBlocks` entry).

This is distinct from the two prior `TestNodeClusterSuite` entries in the ledger (one a Proxmox VM-provisioning "no worker upid" failure, the other a `TestThreeNodesCluster` apiserver-discovery/REST-mapper cache bug) and from the containerd-snapshot `CREATING_VOLUME` stall seen for `TestAppLocalInfo`/`lps-app` — none involve this virtctl/CDI-uploadproxy race. `TestMgmtProxy` itself, and this `RolloutDiskToPVC`/uploadproxy-503/stuck-`PrepareDone` mechanism, do not appear anywhere in the ledger, so this looks like a first occurrence, not a known/recurring issue — notably, the volumemgr files implementing this clustered-PVC create/retry path (`retryclustervolume.go`, `acceptclustercontenttree.go`, `pvcadoptprobe.go`) are very recent additions (last touched 2026-10-27), consistent with a still-maturing code path. No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestPortScanSuite: failure analysis

#### TestExternalPortScanKubevirt

##### Failure

```
Timed out waiting for cluster node "edge-dev" to become ready
```

##### Claude's conclusion

###### Root cause

Live inspection shows `edge-dev`'s k3s node reports `Ready=True`, but `evetest cluster info` shows `storage:{health:SERVICE_STATUS_FAILED}` and `admission_status:NODE_ADMISSION_JOINING` — the node never finishes joining because Longhorn storage never comes up. `kubectl get pods -A` confirms most of `longhorn-system` (csi-attacher/provisioner/resizer/snapshotter, longhorn-csi-plugin, the instance-manager) are stuck in `ContainerCreating`/`CreateContainerError`. Events show why: image pulls for these small (15-35MB) CSI sidecars are taking **5-8 minutes each** instead of seconds, and once pulled, containerd fails with `context deadline exceeded` and `failed to reserve container name ... is reserved for <id>` (a stuck/duplicate container-create race). `uptime`/`vmstat` on the device show load average **9.93 on a 4-vCPU VM** with CPU `wa` (iowait) at 55-64% — the node is severely overloaded, not genuinely broken.

This is the same resource-contention failure mode documented twice already in the ledger: the 2026-11-17 `TestVaultZvolTrimReclaimsBlocks` entry (disk/control-plane starvation from simultaneous kubevirt+CDI+longhorn first-boot on a single 4vCPU/8GB VM) and the 2026-11-15 `edge-dev3` entry (longhorn/CRD stuck during the same rapid-fire bring-up). The exact test (`TestPortScanSuite/TestExternalPortScanKubevirt`) and its generic `WaitForClusterNodeIsReady` message haven't appeared in the ledger before, so this is a new symptom, but it shares the same underlying known/recurring root cause (HV=k single-node bring-up overwhelming a 4vCPU/8GB test VM) that has now manifested at least three times since 2026-11-15.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```
Timed out waiting for cluster node "edge-dev" to become ready
```

##### Claude's conclusion

This confirms the identical mechanism: "housekeeping took too long" kubelet stalls, slow kine SQL inserts (1.3s), and pod image pulls taking 5+ minutes — all symptoms of the same disk/CPU-starvation-driven control-plane slowness seen yesterday.

###### Root cause

Live evidence on the paused device matches last night's (2026-11-18, run #24) `TestStorageSuite/TestVaultZvolTrimReclaimsBlocks` failure almost exactly: `vmstat` shows 40–49% iowait with up to 5 processes blocked on disk, kubelet logs repeated "Housekeeping took longer than expected" (up to 5.7s) and a 1.3s slow SQL insert into the k3s `kine` sqlite store, and `kubectl get pods -A` shows the entire longhorn CSI stack (csi-attacher/provisioner/resizer/snapshotter/csi-plugin) stuck in `ContainerCreating` for 2+ minutes while `cdi-apiserver`, `cdi-deployment`, `cdi-operator`, and both `virt-operator` replicas have already restarted once. `evetest cluster info` confirms `storage:{health:SERVICE_STATUS_FAILED}` even though the k8s node `Ready` condition is `true` — the same contradictory signature as yesterday.

This is a **known, recurring issue**: the identical test, failure message ("Timed out waiting for cluster node \"edge-dev\" to become ready"), and root-cause mechanism (heavy zvol-trim I/O competing with first-boot kubevirt/CDI/longhorn bring-up on a resource-constrained 4-vCPU/8GB VM, starving k3s/kine control-plane writes) was already documented in last night's ledger entry (2026-11-18), where it was noted as the *first* occurrence. Tonight is the second consecutive night this exact failure has reproduced, confirming it as an ongoing resource-starvation problem on this test rather than a one-off flake — it is not a new independent bug.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```
timed out after 10m0.017100613s (excluding download) waiting for app "a15c8270-107b-41d6-8736-a3141867c702" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: HALTING)
```

##### Claude's conclusion

**Root cause:** The app failed to reach RUNNING within the test's 10-minute window because the kubevirt control plane was still recovering from the device reboot performed as part of the baseos upgrade. Live evidence: `app-info` shows the VM's first post-upgrade boot attempt at 04:26:33 hit `appErr: "...failed calling webhook \"virtualmachinereplicaset-validator.kubevirt.io\": ... dial tcp 10.43.17.52:443: connect: connection refused"` at 04:27:23, driving the app into `HALTING` where it stayed (no VMI/VM/VMIRS existed at all afterward — confirmed via `kubectl get vmi,vm,vmirs` returning "No resources found" at the time of the test timeout). `kubectl describe pod virt-api` corroborates: its sandbox was recreated ~10 minutes before investigation (consistent with the post-upgrade reboot), the container restarted later, and its readiness probe was still failing minutes after that due to cert-secret mount races (`object "kubevirt"/"kubevirt-virt-api-certs" not registered`). domainmgr/zedmanager did eventually retry and succeed — `app-info` now shows a new successful boot at 04:38:19 with `state:RUNNING` — but that recovery landed after the test's fixed 10-minute timeout had already fired at ~04:36. The two sibling KVM-hypervisor upgrade tests in the same run (`TestEVEUpgradeKVMtoKVM`, `TestEVEUpgradeKVMtoKVMWithOCIDatastore`) passed, confirming this is specific to the kubevirt control-plane's slow post-reboot bring-up, not a generic upgrade-path regression.

This failure shares its root cause with no other failure in this run — it stands alone. I searched `live-ledger.md` for `kubevirt`, `virt-api`, `webhook`, `virtualmachinereplicaset-validator`, and `TestEVEUpgradeKubevirtToKubevirt` and found no prior match; the ledger's existing kubevirt-related entries concern unrelated issues (zvol-trim I/O contention, longhorn CRD discovery cache corruption, a failover/pod-naming deadlock). So this appears to be a new/first-seen failure mode, not a previously known recurring issue.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev2")
```

##### Claude's conclusion

I have enough evidence to conclude.

**Root cause:** All three nodes in `TestThreeNodesUpgrade` independently fell into k3s single-node bootstrap mode instead of joining as a cluster — `k3s-install.log` on edge-dev1, edge-dev2, and edge-dev3 all show `First time for k3s install` / `Single node mode prepare config.yaml for <node>` within the same second the config was applied (04:47:57–04:48:03), confirming `cluster-init.sh`'s one-shot, no-retry check for the `/var/lib/edge-node-cluster-mode` marker lost the race against zedkube processing the `EdgeNodeClusterConfig` on every node this run (not just one, as in the prior occurrence). `kubectl get nodes` on each device independently shows only itself, and the cluster's reported storage health stays `SERVICE_STATUS_FAILED` because each node then tries to stand up its own full kubevirt+CDI+longhorn stack alone, overloading the 4-CPU/8GB VM: `cdi-operator`/`virt-operator` are crash-looping on `leader election lost: context deadline exceeded` against a throttled apiserver, and Longhorn's `engine-image`/`instance-manager` pods have been stuck in `ContainerCreating` for 6+ minutes.

This shares the identical root-cause mechanism as the `TestThreeNodesCluster`/`TestNodeClusterSuite` failure already in the ledger (first recorded 2026-11-15, run #19): the same `cluster-init.sh` first-boot race leaving a node in standalone single-node mode. That prior occurrence affected only `edge-dev3`; this run is a more severe manifestation where all three nodes lost the race simultaneously. So this is a known, recurring issue (present since at least 2026-11-15) rather than a new bug, and it is unrelated to the earlier `TestEVEUpgradeKubevirtToKubevirt` failure investigated in this same run (that one was a post-reboot kubevirt-webhook timing issue in a different suite/test, with no connection to cluster-join bootstrap timing).

## [2026-11-18 -- 0.0.0-17.0-stable-53602206 (run #24)](https://github.com/lf-edge/eve/actions/runs/44219982308)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/24/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x17ee49a2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x17ee499fb860>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

**Root cause:** The test (`passthrough_test.go:396` → `ensureNetworkOrder`/`ensureNetworkInfoOrder` at `nicchange_test.go:177-188`) expects the app's `Network` list in `ZInfoApp` to include the passthrough adapter `ethernet1` alongside the virtual NICs. Live `evetest eve app-info passthrough-app` on the paused device confirms the gap directly: once the app settles into its final `RUNNING` state, `assignedAdapters` correctly reports `ethernet1` (member `eth1`), but `network:` only lists the 4 virtual VIFs (`vif0`, `newvif1`, `newvif2`, `newvif3`) — never `ethernet1` — so the list never reaches the 5 entries the test's `Eventually` polls for, and it times out after 180s. In pillar, `pkg/pillar/cmd/zedagent/handlemetrics.go:1209` builds this `ifNames`/`Network` list solely from `aiStatus.GetAppInterfaceList()` (virtual adapters), with no merge of `aiStatus.IoAdapterList` (passthrough adapters).

This is the identical root cause documented in yesterday's (2026-11-17, run #22) ledger entry for this same test: master commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") adds exactly this merge via an `orderedAppNetworkEntries` helper, but `git merge-base --is-ancestor 979ea453c HEAD` confirms it is still not present on `17.0-stable` (current HEAD `53602206a`). This is a known, recurring issue — first surfaced in the 2026-11-17 nightly after the NIC-change tests were restored from master on 2026-11-03 — and today's failure is a straightforward repeat of that unfixed backport gap, not a new bug.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.000s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x17ee49a2c830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x17ee499fb860>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

Live evidence confirms the pattern exactly: after the app is reconfigured to add passthrough adapter `ethernet1` (member `eth1`) and settles into `RUNNING`, `assignedAdapters` correctly lists it, but `network:` still reports only `vif0` — the test's `Eventually` at `nicchange_test.go:177` keeps waiting for 2 network entries that will never arrive, hence the 180s timeout (`len:1` vs expected `2`).

This is the exact same root cause already documented in this run's `live-investigation.md` for `TestNetworkAdapterPassthrough` (and in the ledger as a known/recurring issue first surfacing 2026-11-17): zedagent's `PublishAppInfoToZedCloud` (`pkg/pillar/cmd/zedagent/handlemetrics.go`) builds the app's `Network` list purely from `aiStatus.GetAppInterfaceList()` (virtual VIFs), with no merge of `IoAdapterList` passthrough adapters. The fix exists on master (commit `979ea453c`, "zedagent: report passthrough NICs in app info and metrics", via an `orderedAppNetworkEntries` helper) but is not present on `17.0-stable` (current HEAD `53602206a`). This `TestNetworkAdapterPassthroughChange` failure is the same missing-backport gap as the other test in this suite run, just manifesting on the "change" variant of the scenario (1 entry present vs. 2 expected, instead of 4 vs. 5) — not a new or independent bug.

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"F70G3379" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/clear"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd5"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd3"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"nbd10"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd2"} storageList:{device:"nbd6"} storageList:{device:"nbd14"} storageList:{mountPath:"/hostfs" total:279} storageList:{device:"nbd1"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/ingested"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd13"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd7"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"vda" total:65536} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/memory-monitor/output"} bootTime:{seconds:1794977251} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-53602206-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"b87d3268-7f95-4c0f-94fa-75c720350e2a" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-53602206-kvm-amd64 at 2026-11-18T04:46:43.769865882Z\n" lastRebootTime:{seconds:1794977204 nanos:112195549} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1794977490 nanos:212940881} lastFailed:{seconds:1794977535 nanos:429163179} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1794977535 nanos:428967601} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"2527b87d-b124-439d-9475-45931e0ea60f" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794977490 nanos:212940881}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1794977172 nanos:876133708} lastFailed:{seconds:1794977551 nanos:363417873} lastSucceeded:{seconds:1794977321 nanos:356154279} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794977555 nanos:682111510} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"2527b87d-b124-439d-9475-45931e0ea60f" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794977172 nanos:876133708}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794977555 nanos:682111330} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1794977292 nanos:643429058} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x0cb{E\x99\\\xee\x19\xad#\xc4gy\x99c\x08\xd3&\x02\xd4\x1c\xaf\x9f\xc5Lϟ88\x9eh\x9d"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` shows exactly the mechanism the test is stuck waiting on. There are two DPC entries: the new one (`TimePriority 04:51:30`, `PNAC.Enabled:false` — the disable step) never succeeds (`LastSucceeded: 0001-01-01`, permanently failing with "context deadline exceeded" reaching `adam.evetest` from `src IP 172.20.20.123`, the authenticated-network/VLAN‑20 subnet), while the stale prior DPC (`TimePriority 04:46:12`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`) is the one actually active (`CurrentIndex:1`) and succeeding — but now failing PNAC with "No certificate enrollment status found for SCEP profile" (the cert was already removed in step 1, per the test's own cycle). The live interface (`eth0` = `172.20.10.123`) has in fact already reverted to the pre-auth VLAN (10) physically, but `dpcmanager` is still presenting the old, now-broken PNAC-enabled config as current rather than the new disabled one, so the combined condition the test polls for (PNAC disabled *and* pre-auth VLAN) never becomes simultaneously true, hence the 300s timeout.

This is the same class of bug as last night's (2026‑11‑17, run #22) `TestDeviceConnectivitySuite/TestPNACWithProxy` failure, which failed with the identical message "cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN" and the same mechanism (a PNAC-disable/VLAN-move DPC that can't be verified/promoted, leaving `dpcmanager` oscillating back to the stale cert-broken config). It isn't literally logged in the ledger under this test name before, but the identical failure signature appeared the previous night against the sibling `TestPNACWithProxy` test in the same suite — so this is a recurring issue as of 2026‑11‑17, now reproducing in the `WithoutProxy` variant as well, pointing to a shared bug in the PNAC-disable/DPC-fallback interaction rather than two independent flakes.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"7XVTNEKF" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd3"} storageList:{mountPath:"/" total:3898} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd7"} storageList:{device:"nbd15"} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/config" total:5} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/certs"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-1.dat"} storageList:{device:"nbd0"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd6"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd9"} storageList:{device:"nbd5"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/clear"} storageList:{device:"vda" total:65536} storageList:{device:"nbd4"} bootTime:{seconds:1794979872} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-53602206-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"0c108a15-ccd4-40ed-9698-88523e0cff6a" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-53602206-kvm-amd64 at 2026-11-18T05:30:28.803793961Z\n" lastRebootTime:{seconds:1794979829 nanos:80977214} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1794980399 nanos:741927833} lastFailed:{seconds:1794980416 nanos:128584378} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1794980416 nanos:128426592} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"3c02a588-7cdb-4570-8b22-0004472a6d2b" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794980399 nanos:741927833}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1794979798 nanos:342299629} lastFailed:{seconds:1794980431 nanos:240414183} lastSucceeded:{seconds:1794980288 nanos:659552349} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794980436 nanos:644143897} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"3c02a588-7cdb-4570-8b22-0004472a6d2b" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794979798 nanos:342299629}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794980436 nanos:644143597} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1794979911 nanos:121947342} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x0cb{E\x99\\\xee\x19\xad#\xc4gy\x99c\x08\xd3&\x02\xd4\x1c\xaf\x9f\xc5Lϟ88\x9eh\x9d"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

###### Root cause

Live inspection of `/persist/status/nim/DevicePortConfigList/global.json` on the paused device shows the identical mechanism already documented in this run's `live-investigation.md` for `TestPNACWithoutProxy`: the new DPC entry (`TimePriority 05:39:59`, `PNAC.Enabled:false` — the disable/VLAN-move step) never succeeds (`LastSucceeded: 0001-01-01`), permanently failing with "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded" — i.e. it can't reach the controller from the pre-auth VLAN. Meanwhile the stale prior DPC (`TimePriority 05:29:58`, still `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`) remains `CurrentIndex:1` (active, last succeeded 05:38:08) because `dpcmanager` falls back to it when the new disable config fails — and that fallback config is itself failing PNAC with "No certificate enrollment status found for SCEP profile \"new-scep-profile\"" (the cert having already been removed per the test's cycle 1). The device's live interface (`eth0`) is still on `172.20.10.123`, the authenticated VLAN, confirming it never actually moved. This is exactly the oscillation pattern the test polls for (disabled PNAC *and* pre-auth VLAN simultaneously) that never resolves, hence the 300s timeout.

This shares the same root cause as the earlier `TestPNACWithoutProxy` failure already investigated in this run (recorded in `live-investigation.md`) — identical failure signature and identical DPC-fallback mechanism. It is also the same class of bug as last night's (2026-11-17, run #22) `TestPNACWithProxy` failure in the ledger, which failed with the exact same message via the same DPC-oscillation mechanism. This is therefore a known, recurring issue in the PNAC-disable/DPC-fallback interaction, now reproducing for the third time across the last two nightly runs (both `WithProxy` and `WithoutProxy` variants), not a new or isolated flake.

### TestLPSSuite: failure analysis

#### TestAppLocalInfo

##### Failure

```
timed out after 5m0.033474174s (excluding download) waiting for app "690f14e4-842b-4eac-a8b4-27f05fac6542" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `TestAppLocalInfo` reused device `edge-dev` immediately after `TestRadioSilence` (the previous suite test) deliberately rebooted it via the controller at 02:52:54 (device back up at 02:54:15). When `lps-app`'s volume was created at 02:55:30, `logread` on the device shows `CreateVolume` failing with `PrepareContainerRootDir: Could not create snapshot f81ab362...#0.container... parent snapshot sha256:ff3b32ec... does not exist: not found`, and live inspection confirms containerd's `eve-user-apps` namespace currently has **zero images and zero snapshots** (`ctr -n eve-user-apps image ls` / `snapshot ls` both empty). The pubsub trace shows the content tree's `VolumeRefConfig.VerifyOnly` flipping `true → false` right before volumemgr jumped straight to `CreateVolume`, i.e. volumemgr treated the content as already downloaded/verified (stale persisted `VolumeStatus=LOADED` from before the reboot) and skipped re-populating containerd, but the actual containerd content/snapshot for that image didn't survive the reboot. volumemgr never retried after the single failed attempt at 02:55:31, so the app sat in `CREATING_VOLUME` for the full 5-minute timeout. This does not share a cause with any earlier entry, and a ledger search for "snapshot"/"containerd"/"PrepareContainerRootDir" found no prior occurrence, so this appears to be a new/not-previously-recorded failure mode (post-reboot volumemgr/containerd content desync) rather than a known recurring issue. No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.002310373s (excluding download) waiting for app "8965a203-c484-459f-80d0-cb01053fc970" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

I have sufficient evidence to write the conclusion.

**Root cause:** `flowlog-test-app`'s content tree (`e2105587-9107-4e0b-95cf-c75f34e1a1ed`, image `lfedge/evetest-ubuntu-ctr:1.0`) entered `RESOLVING_TAG` at 04:07:33 and never progressed — its live `ContentTreeStatus` still shows `State:101` (RESOLVING_TAG) with an empty `ContentSha256` at the time of pause, 5 minutes later. `zedbox` (pid 2932, 23 threads) is alive and the watchdog isn't tripped, and no `ResolveStatus` was ever published (only a `restarted` marker exists, no error/retry record), consistent with the downloader's resolve goroutine being wedged in its very first `resolveTagsToHash`/`remote.Get` call against the SDN registry rather than having hit and recorded a retryable error. `pkg/pillar/cmd/downloader/resolveimg.go` and `syncop.go` still have no `"context"` import, so that OCI tag-resolve path still has no deadline on the underlying registry HTTP call — unchanged from before.

This is the identical, already-documented recurring issue: the ledger shows the exact same `TestLocalNetworkInstanceSuite/TestFlowLog` failure (stuck in `RESOLVING_TAG`, 5-minute timeout, wedged no-timeout resolver) on 2026-11-15 (run #19) and again on 2026-11-17 (run #22), both attributed to this same missing-timeout code path. It is not related to the other unrelated failures logged for this run's suite (e.g. the TestAppNICsSuite passthrough gap, TestDeviceConnectivitySuite SCEP/PNAC issues) — those are separate suites/mechanisms. No PR diff was supplied for this investigation, so no relatedness verdict is given.
#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000064541s (excluding download) waiting for app "8bb9fcf2-d858-46d4-b9cc-f6e7c6f7f327" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `acl-app-1`'s (and simultaneously `acl-app-2`'s) content-tree resolve of `lfedge/evetest-ubuntu-ctr:1.0` entered `manifestsDescImg`/`remote.Get` against the SDN registry at 04:20:54.321 and never logged completion, error, or retry in the ~5.5 minutes before timeout — no `ResolveStatus` was ever published for either app (`ls /run/downloader/ResolveStatus/` is empty), and `zedbox` (pid 2923) is alive and unwatchdogged, so this is a wedged goroutine, not a crash. I confirmed the registry itself is healthy: `curl` from the device to the same manifest endpoint with the correct Accept headers returns 200 instantly, so the hang is isolated to the resolver's own HTTP call, not the registry.

This is the same root cause already identified for `TestFlowLog`'s failure earlier in this same suite run (also RESOLVING_TAG, same image, same wedged `manifestsDescImg`/`remote.Get` pattern, no ResolveStatus emitted) — both trace back to `pkg/pillar/cmd/downloader/resolveimg.go`/`syncop.go` still lacking any `context` import, meaning the OCI tag-resolve path has no deadline on the underlying registry HTTP call. Per the ledger, this exact failure signature (stuck in RESOLVING_TAG under the 5-minute timeout, attributed to the same missing-timeout resolver code) is a known recurring issue going back to at least 2026-11-15 (run #19) and recurring again on 2026-11-17 (run #22); this is simply a second test within the same nightly run hitting the identical unfixed bug.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:172 with:
the surviving VMIRS must be the NEW generation "failover-purge-app-98c03-1", not a stale one
Expected
    <string>: failover-purge-app-98c03-0
to equal
    <string>: failover-purge-app-98c03-1
```

##### Claude's conclusion

This confirms the exact same mechanism documented in the ledger: `checkAppsFailover` on edge-dev2 is looking for a pod named for the new generation (`failover-purge-app-98c03-1`) but the actually-running pod is still named for the old generation (`failover-purge-app-98c03-0xpmsv-jxhxv`), so it never matches, `ScheduledOnThisNode`/`AppKubeStatus` stay `false`/`NotInCluster`, `onTheDevice` stays `false`, and `zedmanager.publishAppInstanceStatus` stays permanently suppressed — so no new-generation domain config is ever issued and the stale generation-0 VMIRS just sits there.

###### Root cause

This is the **same known `zedkube`/`zedmanager` failover-detection deadlock recorded in the ledger**, first seen 2026-11-15 (run #19) and recurring again 2026-11-17 (run #22) and now 2026-11-18 (run #23) — three consecutive nightly occurrences, always in `TestNodeClusterResilienceSuite/TestVMAppPurgeDuringFailover`.

Live evidence on edge-dev2 confirms the mechanism directly: `kubectl get vmirs/vmi/pods -n eve-kube-app` shows only the **old**-generation `failover-purge-app-98c03-0` VMIRS/VMI still running (pod `virt-launcher-failover-purge-app-98c03-0xpmsv-jxhxv`), 23 minutes old, with no generation-`1` object ever created. Logs show `zedkube.checkAppsFailover` repeatedly logging `pod virt-launcher-failover-purge-app-98c03-0xpmsv-jxhxv, looking for cont failover-purge-app-98c03-1` — the pod-name match against the new (post-purge) generation never succeeds because the actually-scheduled pod is still the old generation. This leaves `ScheduledOnThisNode=false`/`AppKubeStatus=NotInCluster`, so `zedmanager.getKubeAppActivateStatus` reports `onTheDevice false` continuously (03:44–03:45 and throughout the 900s wait), `publishAppInstanceStatus` stays permanently "suppressed," and `zedmanager` never hands a new domain config to `domainmgr` — so the old-generation VMIRS simply never gets replaced, producing exactly the "stale generation-0 survives" assertion failure seen here.

This is a recurring, known issue (not new), unrelated to the `TestDNIDandBackupDNID`/`TestVMIRSStrandedReplicasRecovery` failures also present in this run's artifact directory. No PR diff was supplied for this investigation.

### TestNodeClusterSuite: failure analysis

#### TestThreeNodesCluster

##### Failure

```
Failed to setup devices [edge-dev1 edge-dev2 edge-dev3]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev1": failed to create VM 118 for device "eve-17216b61-edge-dev1": 500 got no worker upid - start worker failed
```

##### Claude's conclusion

###### Root cause

The test never got a chance to run — `evetest status` confirms the suite failed entirely during device setup, and `evetest eve ssh`/`sdn status` both report **no devices exist** (SDN client not initialized), since teardown wiped everything after the failed setup attempt.

Looking at the `gotest.json` trace: `edge-dev2` (VM 118) and `edge-dev3` (VM 119) were successfully prepared as powered-off Proxmox VMs at 03:19:33 and 03:19:36, but the parallel VM-creation call for `edge-dev1` (also assigned VM id 118, reused from an earlier failed/torn-down attempt) failed at 03:19:36 with `500 got no worker upid - start worker failed` — a Proxmox API error meaning the host's task-worker process couldn't even be spawned for that `qmcreate` call. This happened purely on the Proxmox hypervisor host, before any EVE image booted, so there's no pillar/zedbox state to inspect.

This is the same general class of failure as `TestPcibackErrorSuite/TestReportWarningsOnly` in the 2026-11-17 ledger entry — a Proxmox-side VM-provisioning failure (that one was a storage-lock timeout, `"can't lock file ... got timeout"`) rather than an EVE/pillar defect — but with a different specific error text (`"no worker upid"` vs. the lock-timeout message), and it doesn't appear verbatim anywhere in the ledger, so by the ledger's own search it's not a recorded/known occurrence of this exact message. It does share a plausible mechanism with that prior incident though: both are Proxmox host resource-contention failures surfacing when multiple VMs are provisioned in quick succession (this suite stands up 3 EVE VMs + an SDN VM nearly simultaneously), suggesting a recurring theme of Proxmox host-side task/worker-queue strain under concurrent VM creation rather than two unrelated one-off glitches.

No PR diff was supplied for this investigation, so no relatedness verdict is given.

### TestSecuritySuite: failure analysis

#### TestAppVTPMIdentitySurvivesReboots

##### Failure

```

Timed out after 305.788s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_helpers_test.go:127 with:
read guest TPM NV marker: 
Unexpected error:
    <*fmt.wrapError | 0x1da817e237a0>: 
    unable to reach app "61a6d5d1-de5d-4de2-8574-d3b686eb1ad7" SSH on device "edge-dev": no reachable endpoint among [172.20.20.123:2222]
    {
        msg: "unable to reach app \"61a6d5d1-de5d-4de2-8574-d3b686eb1ad7\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.20.123:2222]",
        err: <*errors.errorString | 0x1da8187f0680>{
            s: "no reachable endpoint among [172.20.20.123:2222]",
        },
    }
occurred
```

##### Claude's conclusion

No direct match — confirmed this is a new finding, not previously recorded in the ledger. I have enough evidence to write the conclusion.

###### Root cause

**Confirmed from live evidence**, not a known/recurring issue per the ledger (no match for `TestAppVTPMIdentitySurvivesReboots` or this failure signature there), and it does not share a root cause with any earlier failure in this run — this was the only failure for `TestSecuritySuite` tonight.

After the test's device reboot completed (~02:55:11), the guest VM for app `vtpm-identity` did not actually come back up until **03:00:18** — a flat 5-minute gap, confirmed via `evetest eve app-info` (no `bootTime` entry between 02:54 and 03:00:18) and via domainmgr's persisted logs, which show zero activity on this app's UUID for that entire window. The guest's SSH port-forward (`172.20.20.123:2222`) was therefore genuinely unreachable the whole time, not a networking bug — current NAT/ACL rules on the device are correct, confirming this. The test's own 305.8s `Eventually` budget expired 2 seconds *before* the VM actually started booting, i.e. this was a hairline-tight race against a fixed internal delay rather than a hang.

Zedmanager's logs pinpoint the mechanism exactly: at the first post-reboot `doUpdate` for this app (02:55:14.140), `checkLowPriorityApps`'s active-app-UUID lookup (`activeapp.LoadActiveAppInstanceUUIDs`, `pkg/pillar/cmd/zedmanager/updatestatus.go:190-210`) returned empty, so the app — even though it really was the active app pre-reboot — got marked `NoBootPriority=true` ("low priority app ..."). Three seconds later the same lookup *did* find this UUID, but that's irrelevant: once `NoBootPriority` is set, the app can only be released by `checkLowPriorityApps` (`pkg/pillar/cmd/zedmanager/zedmanager.go:690-716`), gated by `runningCount >= len(activeMap)` **or** a hardcoded `waitForAppsToStartTimeout = 5 * time.Minute` fallback (`zedmanager.go:41`). Since this device runs only this one app, `activeMap` = {itself}, and it can never count as "running" while it's the very thing being gated — a self-referential deadlock that only the 5-minute timeout can break. That is exactly why the VM booted at 03:00:18, 5:04 after the 02:55:14 gating decision.

This is a genuine zedmanager boot-order logic gap (a race between `activeapp.LoadActiveAppInstanceUUIDs` and the first post-reboot config pass, worsened by the single-app degenerate case), not test flakiness — it will deterministically cost ~5 minutes on every device reboot that hits this race, which is why it landed just over this test's timeout budget.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```
Timed out waiting for cluster node "edge-dev" to become ready
```

##### Claude's conclusion

###### Root cause

Live inspection shows the device is **I/O-saturated**, not actually stuck: `vmstat` shows 64–71% iowait with 11 processes blocked on disk, and `dmesg` shows a clocksource watchdog skip of 4.4s (a multi-second scheduling stall). `/persist/kubelog/k3s.log` shows the root cause chain: k3s's sqlite-backed `kine` store is timing out (`rpc error: ... DeadlineExceeded ... kine.sock`), which cascades into apiserver `http: Handler timeout`s on nearly every request, which in turn causes repeated leader-election losses for `cdi-operator`, `cdi-controller`, and `virt-operator` (`context deadline exceeded` on `coordination.k8s.io` lease PUTs). Those operators are consequently CrashLoopBackOff'ing, and the longhorn CSI plugin/csi-attacher/csi-provisioner pods have been stuck in `ContainerCreating` for 2+ minutes — so storage never reaches ready. `evetest cluster info` confirms this directly: `storage:{health:SERVICE_STATUS_FAILED}` even though the k8s node `Ready` condition itself is `true`.

`TestVaultZvolTrimReclaimsBlocks` is a heavy zvol-trim I/O test running under `HV=k` (kubevirt/k3s), so its own disk workload is competing with k3s/kine/etcd writes and the simultaneous first-boot bring-up of kubevirt+CDI+longhorn on a single 4-vCPU/8GB VM — overwhelming the shared disk and starving the control plane's lease/heartbeat traffic within the test's 20-minute `WaitForClusterNodeIsReady` window.

This is a different mechanism from the `TestNodeClusterSuite/TestThreeNodesCluster` ledger entry (2026-11-17), which was a kube-apiserver discovery/REST-mapper cache bug after a first-boot single-vs-cluster race — here the apiserver's discovery works fine, it's genuine I/O/CPU resource starvation. `TestStorageSuite`/`TestVaultZvolTrimReclaimsBlocks` does not appear anywhere in `live-ledger.md`, so this is the first recorded occurrence of this specific failure — not a known/recurring issue as far as the ledger shows, though it shares a superficial symptom (stuck longhorn/CDI pods) with that unrelated cluster-suite bug from the prior run.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNIPortConfigRace

##### Failure

```

Told to stop trying after 2.152s.
Stop waiting for: multiswitch-ni is ONLINE with 2 assigned adapters
Network instance is in error state
networkID:"20dca189-65b4-4892-9638-09904a5aba59" networkVersion:"1" instType:1 displayname:"multiswitch-ni" bridgeNum:1 networkErr:{description:"failed to select ports for network instance 20dca189-65b4-4892-9638-09904a5aba59: no port is matching label 'multiswitch-ports'" timestamp:{seconds:1794976050 nanos:191116047} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500
```

##### Claude's conclusion

###### Root cause

This is a transient convergence race, not a real network-instance misconfiguration. The live config (`evetest eve config`) confirms `ethernet1`/`ethernet2` are correctly labeled `multiswitch-ports`, and the device's live `ni-info` shows `multiswitch-ni` *did* reach `ZNETINST_STATE_ONLINE` with both `ethernet1`/`ethernet2` assigned — just not within the window the test allowed.

Device logs pulled directly from `/persist/newlog/collect` on the paused device show why: right after the port config was applied, `DeviceNetworkStatus` briefly carried `BridgeIfInstanceID: 0` for the two `multiswitch-ports`-labeled interfaces (eth1/eth2), i.e. zedrouter/nim hadn't yet finished associating those ports with their bridges in the DPC. Zedrouter's port-selection ran during exactly this gap at 04:27:30 and (correctly, for that instant) reported "no port is matching label 'multiswitch-ports'" → NI state ERROR. The DPC was still in `DPC_IPDNS_WAIT`/retry at 04:27:36 (`nim` log: "DPC verify: ports ... not ready: will retry"), and only once eth1/eth2 got their IP/DNS test results populated did the bridge association settle and the NI flip ERROR→ONLINE at 04:27:37 — about 7s after the error, but the test's `Eventually` only waited 2.152s before failing (`switch_config_race_test.go:318`).

This is literally the race the test's name (`TestSwitchNIPortConfigRace`) is designed to exercise, but its timeout here is too tight for the convergence time actually observed in this run; it's not an independent regression unrelated to the suite's purpose. The ledger has no prior entry for `TestSwitchNetworkInstanceSuite`/`TestSwitchNIPortConfigRace` (only `TestAppNICsSuite`, `TestDeviceConnectivitySuite`, `TestLocalNetworkInstanceSuite`, `TestNodeClusterResilienceSuite`, `TestNodeClusterSuite`, `TestPcibackErrorSuite` appear in the 2026-11-15/11-17 entries), so this is a new/first occurrence, not a known recurring failure, and it shares no root cause with those earlier logged failures.

## [2026-11-17 -- 0.0.0-17.0-stable-1f5bee62 (run #22)](https://github.com/lf-edge/eve/actions/runs/43999720381)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/22/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:4, cap:4>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x18669ce00830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x18669cdecd20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 5
```

##### Claude's conclusion

I have enough evidence; no need for further lookups.

**Root cause:** The test's final assertion (`ensureNetworkOrder` at `passthrough_test.go:397`, resolving through `ensureNetworkInfoOrder` at `nicchange_test.go:177`) expects the app's reported `Network` list to include the directly-assigned passthrough adapter `ethernet1` alongside the four virtual NICs (5 entries total). Live `evetest eve app-info` on the paused device shows only 4 `network` entries (`vif0`, `newvif1`, `newvif2`, `newvif3`) — `ethernet1` is reported solely under `assignedAdapters`, never added to `Network`. This matches the current `pkg/pillar/cmd/zedagent/handlemetrics.go::PublishAppInfoToZedCloud`, whose `Network` loop is built purely from `aiStatus.GetAppInterfaceList()` (virtual VIFs only, via `AppNetAdapters`) with no code path for `IoAdapterList`/passthrough adapters. On `master`, commit `979ea453c` ("zedagent: report passthrough NICs in app info and metrics") adds exactly this behavior via a new `orderedAppNetworkEntries` helper that merges virtual and directly-assigned adapters — but that commit is not an ancestor of this `17.0-stable` branch. This `evetest` test file was restored unmodified from master (`aff0ee204`, "evetest: restore NIC change tests"), so it carries an expectation the corresponding pillar feature backport never brought along. This is not a flake and doesn't share a cause with the unrelated `TestFlowLog`/cluster failures in the 2026-11-15 ledger entry; it is also not previously listed in the ledger, so this appears to be a newly-surfaced gap (missing backport) rather than a recurring/known issue, first exposed now that the NIC-change tests were restored on 2026-11-03.
#### TestNetworkAdapterPassthroughChange

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/nicchange_test.go:177 with:
Expected
    <[]*info.ZInfoNetwork | len:1, cap:1>: [
        {
            state: {
                NoUnkeyedLiterals: {},
                DoNotCompare: [],
                DoNotCopy: [],
                atomicMessageInfo: {
                    GoReflectType: <*reflect.rtype | 0x15a7e60>{
                        t: {Size_: 0x8, PtrBytes: 0x8, Hash: 300382088, TFlag: 41, Align_: 8, FieldAlign_: 8, Kind_: 22, Equal: 0x41a620, GCData: 1, Str: 204503, PtrToThis: 0},
                    },
                    Desc: <*filedesc.Message | 0x18669ce00830>{
                        Base: {
                            L0: {
                                FullName: "org.lfedge.eve.info.ZInfoNetwork",
                                ParentFile: {
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescriptor: ..., NumEnums: ..., NumMessages: ..., NumExtensions: ..., NumServices: ..., TypeResolver: ..., FileRegistry: ...},
                                        allEnums: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allMessages: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        allExtensions: [],
                                        allServices: [],
                                    },
                                    L1: {
                                        Syntax: 3,
                                        Edition: 999,
                                        Path: "info/info.proto",
                                        Package: "org.lfedge.eve.info",
                                        Enums: {List: ..., once: ..., byName: ...},
                                        Messages: {List: ..., once: ..., byName: ...},
                                        Extensions: {List: ..., once: ..., byName: ...},
                                        Services: {List: ..., once: ..., byName: ...},
                                        EditionFeatures: {
                                            StripEnumPrefix: ...,
                                            IsFieldPresence: ...,
                                            IsLegacyRequired: ...,
                                            IsOpenEnum: ...,
                                            IsPacked: ...,
                                            IsUTF8Validated: ...,
                                            IsDelimitedEncoded: ...,
                                            IsJSONCompliant: ...,
                                            GenerateLegacyUnmarshalJSON: ...,
                                            APILevel: ...,
                                        },
                                    },
                                    once: 1,
                                    mu: {
                                        _: {},
                                        mu: {state: ..., sema: ...},
                                    },
                                    L2: {
                                        Options: 0x8e0b20,
                                        Imports: [..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ..., ...],
                                        OptionImports: nil,
                                        Locations: {List: ..., File: ..., once: ..., byPath: ...},
                                    },
                                },
                                Parent: <*filedesc.File | 0x18669cdecd20>{
                                    fileRaw: {
                                        builder: {GoPackagePath: ..., RawDescrip...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

to have length 2
```

##### Claude's conclusion

This confirms it: live `app-info` shows `assignedAdapters` now contains `ethernet1` (the passthrough NIC added at runtime via adapter-change), but `network` still only has the single `vif0` entry — `ethernet1` never gets added to the `Network` list the test checks.

**Root cause:** Same gap as the earlier `TestNetworkAdapterPassthrough` failure in this run — zedagent's `PublishAppInfoToZedCloud` (`pkg/pillar/cmd/zedagent/handlemetrics.go`) builds `Network` only from `aiStatus.GetAppInterfaceList()` (virtual VIFs), with no path for directly-assigned/passthrough adapters (`IoAdapterList`). Live `evetest eve app-info` confirms this directly: after the adapter-change config bumps the app to use passthrough `ethernet1` (`eth1`), the status correctly shows `assignedAdapters:{...name:"ethernet1"...}`, but `network` still lists only `vif0` — exactly matching `ensureNetworkInfoOrder` expecting 2 entries and getting 1. This is the master-only fix (`979ea453c`, "zedagent: report passthrough NICs in app info and metrics") not being present on `17.0-stable`, which the NIC-change tests (restored from master via `aff0ee204`) now exercise. This is the identical root cause documented in this run's earlier `TestNetworkAdapterPassthrough` failure, not a separate bug, and it is not yet listed in the ledger since this is the first nightly run to surface it (following the 2026-11-03 test restoration).

### TestDeviceConnectivitySuite: failure analysis

#### TestPNACWithoutProxy

##### Failure

```

Timed out after 180.001s.
Expected to satisfy: Device has enrolled certificate for 802.1x
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"TNJ8YBB4" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/log"} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"nbd14"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/" total:3898} storageList:{device:"nbd1"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd12"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/nettrace"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd6"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/config" total:5} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd13"} bootTime:{seconds:1794881727} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-1f5bee62-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"87866b12-5946-4178-894d-8fe5c6a889f9" lastRebootReason:"NORMAL: First boot of device - at 2026-11-17T02:15:58.453655005Z" lastRebootTime:{seconds:1794881758 nanos:453655005} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1794881841 nanos:619860731} lastSucceeded:{seconds:1794881849 nanos:997066748} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"SCEP GetCACert failed: SCEP GetCACert request failed (HTTP status 0): All attempts to connect to http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert failed: send via eth0 with src IP 172.20.10.123: Get \"http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert\": dial tcp: lookup scep-server.test on 127.0.0.1:53: skipped nameserver 127.0.0.1:53: DNS server is from a different network" timestamp:{seconds:1794881852 nanos:319498222} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"bd8d6a38-1b1f-403c-87a7-ba040eab25fe" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794881841 nanos:619860731}} pnac_status:{enabled:true err:{description:"SCEP GetCACert failed: SCEP GetCACert request failed (HTTP status 0): All attempts to connect to http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert failed: send via eth0 with src IP 172.20.10.123: Get \"http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert\": dial tcp: lookup scep-server.test on 127.0.0.1:53: skipped nameserver 127.0.0.1:53: DNS server is from a different network" timestamp:{seconds:1794881852 nanos:317423708} severity:SEVERITY_ERROR}}}}} HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1794881826 nanos:863416223} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"o\xf6\x8eb\xe93o+}~\xfd\xbc\xc5\xdd\xf4\xb9\xbaOm5\xb7q\x82\xdb\xf6\xc0\x92\xc8u\xc8\x1d\x88"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1794881830 nanos:744794011} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev" enrolled_certs:{cert_enrollment_profile_name:"scep-test" subject:{} issuer:{} renew_period_percent:50 status:CERT_STATUS_ENROLLMENT_FAILED err:{description:"SCEP GetCACert failed: SCEP GetCACert request failed (HTTP status 0): All attempts to connect to http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert failed: send via eth0 with src IP 172.20.10.123: Get \"http://scep-server.test:8080/scep?message=scep-test&operation=GetCACert\": dial tcp: lookup scep-server.test on 127.0.0.1:53: skipped nameserver 127.0.0.1:53: DNS server is from a different network" timestamp:{seconds:1794881852 nanos:317423708} severity:SEVERITY_ERROR}}
```

##### Claude's conclusion

###### Root cause

The test's own config intentionally set `scep.retry.interval` to `10` seconds (visible in the device's reported `configItemStatus`), presumably so SCEP/802.1x enrollment retries would be fast enough for a 180s test window — but pillar's `SCEPRetryInterval` global setting enforces a minimum of 60s (`types/global.go:1394`: `AddIntItem(SCEPRetryInterval, 5*MinuteInSec, MinuteInSec, HourInSec)`), so the value was rejected and silently fell back to the **5-minute default**. On the device, the first enrollment attempt (right after boot/DHCP) hit two transient network-bringup errors in a row — `bind: cannot assign requested address` (source IP not yet usable) then a DNS resolve that fell through to `127.0.0.1:53` and got skipped as "from a different network" (`controllerconn/send.go:1037`) — both around 02:17:16–02:17:32. Because the effective retry interval was 300s rather than the intended 10s, the next attempt didn't fire until 02:22:17, and enrollment actually succeeded there (cert published, WPA-Supplicant/802.1x config pushed at 02:22:20) — about 5 minutes after boot, well past the test's 180s timeout, so the test saw the stale `CERT_STATUS_ENROLLMENT_FAILED` snapshot and timed out on a condition that in fact resolved itself shortly after.

This doesn't match any entry in the ledger (which only covers `TestLocalNetworkInstanceSuite`/`TestNodeClusterResilienceSuite` failures from 2026-11-15), so this is the first occurrence of this `TestDeviceConnectivitySuite`/`TestPNACWithoutProxy` failure, not a known recurring issue. It also doesn't share a root cause with the earlier-logged failures (those were a wedged image-resolve goroutine and cluster-failover bugs, unrelated to SCEP/DNS). The underlying issue is best characterized as a test/config mismatch (the attempted 10s interval silently clamped to 300s) compounded by a brief, early-boot DNS flakiness — not a product-side bug in the enrollment logic itself.
#### TestPNACWithProxy

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: cycle 1: enrolled certificate removed, PNAC disabled and the port moved to the pre-auth VLAN
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7797 storage:42022 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"6LMZWK1V" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/hostfs" total:279} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd0"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"vda2" total:10240 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd2"} storageList:{device:"vda1" total:2048 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd7"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd3"} storageList:{device:"nbd9"} storageList:{device:"/persist/vector/data/buffer/v2/dev_upload_socket/buffer-data-0.dat"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/nettrace"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/config" total:5} storageList:{mountPath:"/persist" total:42022 storageLocation:true} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd15"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"vda9" total:43001 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/vault"} storageList:{device:"vda4" total:5 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd10"} storageList:{mountPath:"/" total:3898} storageList:{device:"/persist/vector/data/buffer/v2/keep_sent_queue_socket/buffer-data-0.dat"} storageList:{device:"nbd13"} storageList:{device:"vda3" total:10240 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/clear"} bootTime:{seconds:1794882565} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-17.0-stable-1f5bee62-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"10eae1f4-e713-48b7-9c6c-04c96c4bc0b2" lastRebootReason:"NORMAL: controller reboot at EVE version 0.0.0-17.0-stable-1f5bee62-kvm-amd64 at 2026-11-17T02:28:42.796640498Z\n" lastRebootTime:{seconds:1794882522 nanos:835699880} systemAdapter:{currentIndex:1 status:{version:1 key:"zedagent" timePriority:{seconds:1794882740 nanos:463465742} lastFailed:{seconds:1794882761 nanos:558542964} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 proxy:{} dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)" timestamp:{seconds:1794882761 nanos:558222303} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"19160941-6dbb-4be5-aa2a-d70d6aa5a8a8" config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794882740 nanos:463465742}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"} status:{version:1 key:"zedagent" timePriority:{seconds:1794882489 nanos:592912654} lastFailed:{seconds:1794882778 nanos:189751146} lastSucceeded:{seconds:1794882638 nanos:3850083} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.10.123" defaultRouters:"172.20.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794882782 nanos:116715925} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"19160941-6dbb-4be5-aa2a-d70d6aa5a8a8" mtu:1500 config_source:{origin:NETWORK_CONFIG_ORIGIN_CONTROLLER submitted_at:{seconds:1794882489 nanos:592912654}} pnac_status:{enabled:true err:{description:"No certificate enrollment status found for SCEP profile \"new-scep-profile\"" timestamp:{seconds:1794882782 nanos:116715758} severity:SEVERITY_ERROR}}} lastError:"All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed: send via eth0 with src IP 172.20.20.123: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}} restartCounter:1 HSMStatus:NOTFOUND dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1794882606 nanos:719915134} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"o\xf6\x8eb\xe93o+}~\xfd\xbc\xc5\xdd\xf4\xb9\xbaOm5\xb7q\x82\xdb\xf6\xc0\x92\xc8u\xc8\x1d\x88"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"scep.retry.interval" value:{value:"300" error:"***ParseItem: Error in parsing Item. Replacing it with existing Value. key: scep.retry.interval, value: 10, Existing Value: {Key:scep.retry.interval ItemType:1 IntValue:300 StrValue: BoolValue:false TriStateValue:0}. Err: value out of bounds. Parsed value: 10, Max: 3600, Min: 60"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.deviceinfo.interval" value:{value:"30"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testbetterinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} rebootConfigCounter:1 last_boot_reason:BOOT_REASON_REBOOT_CMD hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_APP_INSTANCE_NET_INTERFACE_CHANGE optional_capabilities:{hw_inventory_support:true} device_name:"edge-dev"
```

##### Claude's conclusion

I have enough evidence now to write the root cause.

###### Root cause

Live inspection of the device's `DevicePortConfigList` (`/run/nim/dummy/DevicePortConfig/*.json` and `/run/nim/DeviceNetworkStatus/global.json`) shows the device never settled into the state the test waits for. The controller pushed a new DPC at `02:32:20` with `PNAC.Enabled:false` (the disable step); that DPC moved the port to a different VLAN (DHCP gave it `172.20.20.123` instead of the authenticated `172.20.10.123`) but then **failed permanently** — `LastFailed:02:32:41`, `LastSucceeded: 0001-01-01` — with the error "All attempts to connect to adam.evetest:443 ... src IP 172.20.20.123 ... context deadline exceeded", i.e. the pre-auth VLAN has no path back to the controller for this DPC. Because that disable/VLAN-move DPC never succeeds, `dpcmanager` falls back to the prior, still-cached DPC (submitted `02:28:09`, `PNAC.Enabled:true`, `CertEnrollmentProfileName:"new-scep-profile"`), which is the one currently active (`CurrentIndex:1` in `DeviceNetworkStatus`) and successfully reaches the controller every ~5s. But that fallback config is now failing continuously with `"No certificate enrollment status found for SCEP profile \"new-scep-profile\""`, consistent with the enrolled cert for that profile already having been removed (step 1 of the test's cycle). So the device is oscillating: cert removed ✓, but PNAC-disable/VLAN-move DPC can't survive because it can't reach the controller (this is the "WithProxy" variant, so it presumably needs a working proxy path through the pre-auth VLAN that isn't functioning here), causing `dpcmanager` to keep reverting to the old PNAC-enabled config and never reporting the combined "disabled + pre-auth VLAN" state the test polls for — hence the 300s timeout.

This shares the general theme of the earlier `TestPNACWithoutProxy` failure logged in this same run (both are PNAC/SCEP state-machine timing issues in `TestDeviceConnectivitySuite`), but the proximate mechanism is different: that one was a SCEP-retry-interval clamp (10s silently became 300s) delaying CA enrollment, whereas this one is a DPC-fallback loop caused by the PNAC-disable/VLAN-move config being unable to reach the controller. Not a mechanical duplicate, but plausibly the same class of bug in the PNAC/DPC interaction under this test suite. This specific failure doesn't appear in the ledger (which only has 2026-11-15 entries for unrelated suites), so it's not yet a known/recurring issue for `TestDeviceConnectivitySuite`.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000062907s (excluding download) waiting for app "0346148d-d62f-421a-95d5-7656e7e90cad" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

I have enough evidence now to write the conclusion.

**Root cause:** `flowlog-test-app` is stuck permanently in `RESOLVING_TAG`. Live device logs show downloader entered `Resolving config <lfedge/evetest-ubuntu-ctr:1.0>` at `03:14:10.783` for content-tree `a0fdf633-...` and never logged a completion ("Resolve config Done"), error, or retry in the ~6 minutes since (two earlier, unrelated resolves of the same image for `app1`/`app2` completed in under half a second each, so this is a hang specific to this one attempt, not a slow registry). `zedbox` (pid 2882) is still alive and the watchdog is unaffected — this is a wedged goroutine, not a crash. Manually querying the SDN registry (`192.168.170.2:5000`) for `/v2/`, `/v2/_catalog`, and the manifest (with correct Accept headers) all succeeded instantly just now, confirming the registry itself is healthy and the hang is isolated to that one resolve call. `pkg/pillar/cmd/downloader/resolveconfig.go` and `syncop.go` still import no `context` package on this branch, so the OCI tag-resolve path still has no deadline on the underlying HTTP call to the registry — unchanged since the last occurrence.

This is the same failure, with the same root cause, as the `TestFlowLog` entry in the ledger from the 2026-11-15 nightly run (#19): a resolver goroutine wedged on `remote.Get`/manifest resolution with no timeout, timing out the test at 5 minutes. This is therefore a known, recurring issue, first recorded on 2026-11-15 and still present/unfixed on 2026-11-17. No PR diff was provided for this run, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.000s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:169 with:
expected exactly one VMIRS for the app, found []
Expected
    <[]string | len:0, cap:0>: nil
to have length 1
```

##### Claude's conclusion

This confirms the deadlock: `AppKubeStatus=NotInCluster`, `ScheduledOnThisNode=false`, `IsDNidNode=false` persisting steadily on edge-dev2 for the whole 15-minute wait, with `zedmanager.publishAppInstanceStatus` permanently "suppressed" and `onTheDevice false` — zedmanager never hands a new-generation domain config to domainmgr, so no VMIRS of either generation is ever created after the old one is torn down. I have enough evidence.

**Root cause:** This is the same `zedkube`/`zedmanager` failover-detection deadlock documented in the ledger's 2026-11-15 entry (also `TestVMAppPurgeDuringFailover`, a different assertion line but the identical mechanism): with `dnidOutageThresholdKey` pinned high, `onTheDeviceForApp` on the node now hosting the app (edge-dev2) never returns true because `checkAppsFailover`'s pod-name matching can't recognize the app as scheduled there once the purge renames the expected pod to the new generation, so `zedmanager` never issues the new domain config. Live evidence from edge-dev2 confirms it directly: `kubectl get vmirs/vmi/pods -n eve-kube-app` show **zero** objects for the app (the old generation's VMI/pod were torn down by ~03:08–03:09 and nothing was ever recreated), while `zedkube.checkAppsStatus`/`zedmanager.getKubeAppActivateStatus` logs repeat `IsDNidNode=false ScheduledOnThisNode=false AppKubeStatus=NotInCluster`, `onTheDevice false` continuously from shortly after the purge (03:07:38) through the 900s timeout (03:22:38) and beyond, with `publishAppInstanceStatus` permanently "suppressed." This run's failure is a harder manifestation of the same bug (no VMIRS at all vs. a stale one surviving), not a new issue — the ledger shows this test hitting exactly this deadlock since at least 2026-11-15 (run #19). No PR diff was supplied for this investigation.

### TestNodeClusterSuite: failure analysis

#### TestThreeNodesCluster

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev3")
```

##### Claude's conclusion

###### Root cause

`edge-dev3` never joined the 3-node cluster — it bootstrapped and is still running as its own standalone single-node k3s cluster (`kubectl get nodes` from `edge-dev1`/`edge-dev2` shows only each other; `edge-dev3`'s own `kubectl get nodes` shows only itself, with `internal_ip:172.20.20.180`, the *management* interface, instead of the cluster interface `10.244.244.4` used by the other two).

The device logs show why: `pkg/kube/cluster-init.sh`'s first-boot path (`First time for k3s install`) checks for the `/var/lib/edge-node-cluster-mode` marker **once, with no retry**, and falls back to single-node setup if it's missing — unlike the restart-case branch, which loops waiting for `EdgeNodeClusterStatus`. zedkube/zedagent did receive and parse the real `EdgeNodeClusterConfig` at `03:13:24` (`JoinServerIP: 10.244.244.2`, `BootstrapNode: false` — correctly configured to join), but `cluster-init.sh` ran its first-boot check 21s later at `03:13:45` and lost the race, logging `"Single node mode prepare config.yaml for edge-dev3"`.

Having gone down the single-node path, `edge-dev3` then got permanently stuck installing its own (unneeded) standalone kubevirt/CDI/longhorn stack: the k3s install log stops dead at `03:15:12 : Installing longhorn version v1.9.1` and never progresses. Live inspection shows `longhorn-driver-deployer`'s init container has been looping on `curl http://longhorn-backend:9500/v1 != 200` for 30+ minutes, because `longhorn-manager`'s informers are stuck with `"the server could not find the requested resource"` for every `longhorn.io` CRD type — even though those CRDs exist (created at `03:15:13`) — because k3s's kube-apiserver logged repeated `"stale GroupVersion discovery"` errors for `cdi.kubevirt.io`/`subresources.kubevirt.io` right after the rapid-fire kubevirt+CDI+longhorn CRD installs, and its discovery/REST-mapper cache never recovered. Since the single-to-cluster transition logic (`check_cluster_config_change`) is gated on `/var/lib/all_components_initialized` (only set once the single-node Longhorn install finishes), and Longhorn never finishes, `edge-dev3` can never transition to join the real cluster — matching the test's exact timeout (30 min from config-applied to all three "waiting for nodes" messages expiring).

This is a new failure — it does not match either of the two prior nightly entries in the ledger (`TestLocalNetworkInstanceSuite/TestFlowLog` download hang, and `TestNodeClusterResilienceSuite`'s stale-cache/zedkube-failover bugs from 2026-11-15); `TestNodeClusterSuite/TestThreeNodesCluster` does not appear there before, so this is not a known/recurring issue as far as the ledger records. No PR diff was supplied for this run, so I can't assess relatedness to a specific code change — the mechanism itself (a first-boot race in `cluster-init.sh` combined with a stuck kube-apiserver CRD-discovery cache) points to a genuine EVE/k3s-provisioning bug rather than a test-harness issue.

### TestPcibackErrorSuite: failure analysis

#### TestReportWarningsOnly

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed waiting for VM 111 creation: task failed on Proxmox: unable to create VM 111 - cannot import from 'local:import/ev-eve-a28439fe-edge-dev-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:001E5676:8188E4C9:6AFBC59B:qmcreate:111:root@pam:)
```

##### Claude's conclusion

###### Root cause assessment

This failure occurred entirely at VM-provisioning time on the physical test host, before EVE itself ever booted — `evetest eve` reports "No EVE devices found" because the device was never successfully created. The first 7 subtests of `TestPcibackErrorSuite` passed reusing one device/VM; only the final subtest, `TestReportWarningsOnly`, needed to set up a *new* device, triggering a fresh qcow2 import onto Proxmox host `farfalle`. That import (`qmcreate:111`) failed because it couldn't acquire `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` within Proxmox's internal timeout — a storage-lock contention error on the hypervisor host itself, not an EVE/pillar defect.

This is a different failure mode from anything in `live-ledger.md` (which covers `TestLocalNetworkInstanceSuite` and `TestNodeClusterResilienceSuite`), and a search of the ledger for "farfalle"/Proxmox/lock-related terms returns zero hits, so this is **not a previously recorded/known issue** — it's the first occurrence in the ledger's history. It also shares no root cause with anything else in this run, since no other suite/subtest failure is reported.

Likely explanation: transient resource contention on the `farfalle` Proxmox host (e.g., another concurrent VM import/teardown holding the ZFS storage lock) rather than any systemic or code-level problem. Since no device ever came up, there's no live pillar/zedbox state to further corroborate or rule this out — the evidence is confined to the broker/Proxmox task error itself.

No PR diff was provided in this investigation, so I'm omitting the RELATED line.

## [2026-11-15 -- 0.0.0-17.0-stable-20cb2032 (run #19)](https://github.com/lf-edge/eve/actions/runs/43691878564)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/19/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.001818169s (excluding download) waiting for app "6aaeb2ef-add5-450a-b0b1-2f3459fefac1" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

zedbox is alive and running (not crashed), consistent with a hung goroutine rather than a process death.

Root cause assessment:

The test app `flowlog-test-app` is permanently stuck in `RESOLVING_TAG` because the downloader's call to resolve `lfedge/evetest-ubuntu-ctr:1.0` against the SDN's local registry (`192.168.170.2:5000`) hung. Device logs show `resolveTagsToHash` → `manifestsDescImg` → `remote.Get(ref, options...)` (go-containerregistry) was entered at `08:55:35.117` and never logged a completion, error, or retry in the ~7 minutes since — zedbox is still alive (pid 2845), so this is a wedged goroutine, not a crash. Manually curling the same registry's `/v2/` and manifest endpoint from the device just now succeeded instantly, so the registry itself is healthy; the hang was specific to that one resolve attempt. Neither `resolveconfig.go` nor `syncop.go` import `context` at all, so the OCI resolve path has no deadline/timeout on the underlying HTTP(S) call — a single slow/stalled connection (e.g. a TLS handshake against what may be a plain-HTTP SDN registry, or a transient connect stall) blocks the resolver forever with no retry, which matches the test's 5-minute timeout. No other test in this run failed, so this doesn't share a cause with an earlier failure in the suite. I don't have access to a "known-issues ledger" from this session to say whether this is a recurring, tracked problem — no such tool or file was reachable here, so I can't confirm recurrence history.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```

vm2 did not fail back to its own designated node edge-dev3
Expected
    <string>: edge-dev1
to equal
    <string>: edge-dev3
```

##### Claude's conclusion

This is a fresh copy, so no PR diff to check against here; this is simply a test-harness bug. I have enough evidence now.

###### Root cause

The test's final placement check (`dnidbackup_test.go:622`) calls `cluster.FindDeviceHostingApp(vm2UUID, 2*time.Minute)` **without** `excludeDevNames`. That function's own doc comment warns this exact call pattern "can return a device that no longer hosts the app" because it checks each device's **last cached** `ZInfoKubeCluster` snapshot before waiting for a fresh one. Live inspection confirms this: `kubectl get vmi` on the cluster shows `vm2` genuinely `Running` on `edge-dev3` (the correct, designated node, VMI age ~77s at investigation time), but `edge-dev1`'s last published app info for vm2 is a stale snapshot from **09:27:49** (state `RUNNING`, `cluster_app_running:true`), dated well before the final purge/failback sequence — `edge-dev1` is simply checked first in the device iteration order and its outdated cached status is returned instead of waiting for `edge-dev3`'s current one.

This does not share a root cause with the earlier `TestVMIRSStrandedReplicasRecovery` run in this suite (it passed, and its `FindDeviceHostingApp` call correctly passes `excludeDevNames`). I have no ledger of past runs available to check for recurrence, and no PR diff was provided to judge relatedness, so I can't speak to either beyond what's visible here. This looks like a test-harness gap (missing `excludeDevNames: edge-dev1` on that specific call), not an EVE product defect — the actual failback appears to have succeeded correctly on the device side.
#### TestVMAppPurgeDuringFailover

##### Failure

```

Timed out after 900.001s.
The function passed to Eventually failed at /evetest/tests/cluster/purge_during_failover_test.go:172 with:
the surviving VMIRS must be the NEW generation "failover-purge-app-1310b-1", not a stale one
Expected
    <string>: failover-purge-app-1310b-0
to equal
    <string>: failover-purge-app-1310b-1
```

##### Claude's conclusion

###### Root cause

Live `kubectl get vmirs/vmi` on edge-dev2/edge-dev3 confirms the VMIRS/VMI are still at the **old** generation (`failover-purge-app-1310b-0`, VMI `...-0nvnnk` running on edge-dev3 since 09:56, well before the purge), even though both surviving nodes' `zedmanager` `UuidToNum` records show `purgeCmdCounter=1` — i.e. the purge config was received and the counter bumped, but nothing ever tore down/recreated the domain to produce generation `-1`.

The device-side logs explain why: `zedmanager` on edge-dev3 is stuck in a `HALTING`/`getKubeAppActivateStatus(...): not designated, ..., onTheDevice false` loop. `onTheDeviceForApp` only returns true if `placedHere` (`IsDNidNode || ScheduledOnThisNode`) or the backup-DNID path fires — and the test deliberately pins `dnidOutageThresholdKey` to 2h, disabling the backup-DNID path. `ScheduledOnThisNode`/`AppKubeStatus` are computed in `zedkube.checkAppsFailover` (`pkg/pillar/cmd/zedkube/failover.go`) by matching pod names against `contName`, which is built from the **new, post-purge** counter (`aiconfig.PurgeCmd.Counter+...`). Since the actually-running pod/VMI is still named for the **old** generation, it matches neither the "terminating" nor "new/case 2" prefix check, so `checkAppsFailover` reports it as if nothing were scheduled on this node at all (log line: `pod virt-launcher-failover-purge-app-1310b-0nvnnk-w5lc5, looking for cont failover-purge-app-1310b-1`). That leaves `ScheduledOnThisNode=false`/`AppKubeStatus=NotInCluster`, so `onTheDeviceForApp` never returns true, and `zedmanager` never hands a new domain config to `domainmgr` (domainmgr logs show zero activity for this app UUID) — a genuine chicken-and-egg deadlock: recognizing "already scheduled here" requires a pod matching the new generation name, but that pod can only exist once the recreation the test is waiting for has already happened.

This is a real EVE/pillar bug in the zedkube failover-detection pod-name matching, not a test-harness issue, and it does **not** share the root cause of the earlier `TestDNIDandBackupDNID` failure in this run (that one was a stale-cache read via `FindDeviceHostingApp` without `excludeDevNames`, a harness-side problem). Notably, this is exactly the deadlock scenario the test's own docstring warns about ("gating the teardown on... where a replica currently happens to be scheduled, would deadlock exactly this case") — the implementation appears to hit that very deadlock.
