# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2027-01-02 -- 0.0.0-13.4-stable-b1df551f (run #238)](https://github.com/lf-edge/eve/actions/runs/53251339040)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/238/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"IUH7Q57Q"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798866439  nanos:156556560}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd5"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd0"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd2"}  storageList:{device:"nbd6"}  storageList:{device:"nbd11"}  storageList:{device:"nbd7"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd8"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{mountPath:"/config"  total:1}  storageList:{mountPath:"/"  total:3908}  bootTime:{seconds:1798866271}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-b1df551f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"576b9475-edf6-48d7-a36f-7ef99f512d1a"  lastRebootReason:"NORMAL: First boot of device - at 2027-01-02T05:05:05.014892365Z"  lastRebootTime:{seconds:1798866305  nanos:14892365}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798866396  nanos:848908056}  lastSucceeded:{seconds:1798866439  nanos:156734304}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798866439  nanos:156556560}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"1955f2c9-eb92-4898-a9fe-3608397e9447"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798866378  nanos:298935893}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x10Z\x10\xd8(Y\xde\xc1\xe8\x13{\xfa\xfb0\xc7\\\xa0PcA\x93~6Е_f\xa7\xf3?]y"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

Confirmed — this matches the exact known pattern byte-for-byte.

**Root cause**: `domainmgr`'s one-shot `checkAndFillIoBundle(1 eth1 ethernet1)` ran at `05:06:38.887Z`, right at the instant the kernel was renaming the interface back from `keth1` to `eth1` (live `dmesg -T` shows `keth1` → `eth1` rename completing at `05:06:38` after NIM had renamed `eth1 → keth1` for passthrough at `05:05:06`, an ~92s window). The scan raced the rename and hit `getMacAddr: Can't find ifname eth1` (`domainmgr.go:3481`), leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since this lookup is never retried — exactly producing the reported "unused assignable adapter with a MAC address" timeout.

This is not a new issue: it's the identical, long-recurring `domainmgr`/kernel-interface-rename race documented extensively in `live-ledger.md`, appearing in essentially every nightly run for `TestAppNICsSuite`/`TestNetworkAdapterPassthrough` since at least 2026-11-20 (run #30), with byte-for-byte the same log signature across dozens of entries (most recently run #228 territory and earlier). It is a long-standing, known/unfixed product race in `pkg/pillar/cmd/domainmgr`, not a new regression, and (per HEAD's unrelated recent commits — zedcloud/vtpm TLS and PCR-bank work) there's no indication the current HEAD commits are implicated.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"NAA7BMDE"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798867927  nanos:81062271}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798867987  nanos:214783712}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798867987  nanos:203592239}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1798867987  nanos:202700235}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{device:"nbd3"}  storageList:{device:"nbd5"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd1"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd2"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd11"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/config"  total:1}  bootTime:{seconds:1798867476}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-b1df551f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"dc4426e2-47dd-49f4-9530-8f0b1113623d"  lastRebootReason:"NORMAL: First boot of device - at 2027-01-02T05:25:11.45174439Z"  lastRebootTime:{seconds:1798867511  nanos:451744390}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798867600  nanos:860383995}  lastSucceeded:{seconds:1798867987  nanos:214849715}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798867927  nanos:81062271}}  usage:PhyIoUsageMgmtOnly  networkUUID:"db30ff98-24bb-479f-a1dc-4c8375b433c6"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798867987  nanos:214783712}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"aed99c0f-6d23-473d-b005-5ee0f92cfe62"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798867987  nanos:203592239}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"ff8e6268-ec7b-4bb2-bb1b-f5d4881e149f"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1798867987  nanos:202700235}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"222bc285-16eb-4ce7-8bc8-1f7e30ba0d30"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798867583  nanos:379386415}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"P\x10\xc9\x7f\xdf\xd3OO\xeb\xf6=\xfad\xea\x95w`\xeb\xd8}\xde6\xb5ґ\xb9f\xe6šV\x03"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the identical recurring bug documented in the ledger: `evetest status` shows `eth2` stuck from boot (`05:27:06`) continuously through my live check at `05:34:07` reporting `interface eth2: no DNS server available` on every ~60s DPC test cycle, while `eth0`/`eth1` succeed repeatedly and `eth3` shows its expected "different network" error — exactly the anomalous single-port pattern the test's failure message (`eth3 has DNS resolution error` expected, but it's actually `eth2`) flags. Live SSH confirms the on-disk DHCP state for eth2 is completely correct (`/run/dhcpcd/resolv.conf/eth2.dhcp` → `nameserver 10.35.3.25`, also merged correctly into `/etc/resolv.conf`), while the device's reported `ZInfoDevice`/DPC state never reflects it — pointing to `nim`'s in-memory per-interface DNS view (`netmonitor.LinuxNetworkMonitor`/`GetInterfaceDNSInfo`, `pkg/pillar/netmonitor/linux.go`) staying stale for eth2 despite the valid lease, same mechanism as before. `evetest broker status` shows a lightly loaded host (7% CPU, no swap), ruling out infra contention.

This is a known, recurring issue: identical `TestDNSFunctionality` failures with this same eth2-stuck/on-disk-correct signature are recorded in `live-ledger.md` for runs #213 (2026-12-28), #198 (2026-12-25), and #183 (2026-12-22), tracing back to at least run #168 (2026-12-19). (Note: a different, unrelated `TestDNSFunctionality` failure mode — a `WatchDeviceInfo` subscribe-after-send race — also recurs in the ledger, most recently run #228/#223, but that one has a different error signature, "ReceiveMatcher's channel must receive something", not seen here.) Recent commits on this branch (`b1df551f9`, `702803088`, `cf0d045c1`, `2375faaca`, `6fa27fa9d`) touch only `vtpm`/`evetpm`/zedcloud-TLS code, not `netmonitor`/`dpcmanager`, so this is unrelated to any recent change.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x233fcc188540
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (5% CPU, no swap), ruling out infra contention. I have enough evidence.

**Root cause:** This is the same long-recurring "DPC cutover race / stale-fallback-masking" failure documented for `TestMgmtTrafficRoutedViaApp`'s "firewall restricted, check 1/2" checkpoint. Live evidence: `adam-stdout` shows the last controller traffic (06:04:23) still arrived from EVE's stale direct eth0 IP `10.60.10.104`, not the app's NATed WAN VIF (`10.60.10.150`); once the firewall rules dropping all non-app-WAN traffic took effect that same instant, silence followed. The live `DevicePortConfigList/global.json` confirms the real app-routed DPC (static `10.60.20.5`/gw `10.60.20.150` on eth1, applied at `06:03:24`) has never once succeeded (`LastSucceeded: 0001-01-01`) through my live check at `06:07:57`, repeatedly failing with `context deadline exceeded` reaching the controller via eth1 — i.e. the genuine app-routed path simply never converged before the test's 180s timeout. `evetest broker status` shows a lightly-loaded host (5% CPU, no swap), ruling out infra contention.

This does not share a root cause with the earlier failure investigated in this same run (`TestDNSFunctionality`, which was an eth2 in-memory-DNS-staleness bug in `nim`/`netmonitor`) — these are different mechanisms in different tests. However, this exact failure is a known, long-recurring issue per the ledger, appearing repeatedly for `TestMgmtTrafficRoutedViaApp` across many runs going back to at least run #30 (2026-11-20), with the identical signature recorded again as recently as run #228 (2026-12-31).

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.001025125s (excluding download) waiting for app "18df4d1e-3c02-4879-8230-5cda6faecf66" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This is the well-known, long-recurring `RESOLVING_TAG` hang in the `TestFlowLog` family. Live device logs show `downloader` processing the resolve request for `flowlog-test-app`'s content tree (`lfedge/evetest-ubuntu-ctr:1.0`, datastore `c6ab11ad-7852-4608-a489-c303ba882f8e`, registry `192.168.170.2:5000`) up through `getDatastoreCredential` at `05:38:05.219Z` — and that is the last log line ever emitted for this resolve, with no completion, retry, or error logged through the test's 5-minute timeout and still none at my live check (~05:44:56Z, ~6.8 minutes later). A live `curl` from the device to the same registry's `/v2/` endpoint returns instantly (`200`, ~9ms), ruling out registry/network unavailability — the resolve's `syncOp` call itself stalled and never returned or logged again, exactly as in prior occurrences. `evetest broker status` shows the host moderately loaded but not overcommitted (8% CPU used, no swap, 68% memory assigned to running VMs), ruling out infra contention as the trigger.

Per `live-ledger.md`, this is an extremely well-established, recurring issue for this exact test family (`TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog`), documented across 35+ prior entries dating back to at least run #30 (2026-11-20) and recurring in nearly every nightly run since, most recently run #233 (2027-01-01, yesterday) — attributed each time to the same mechanism: `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. This is the identical, unrelated mechanism again tonight, not a new regression. No PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 100306e2-ea38-4695-ae0a-586f786a1802 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This is the exact same known, long-recurring regression recorded in the ledger since run #168 (2026-12-19), through run #233 (2027-01-01, last night), with no PR diff supplied here.

**Root cause**: Live logs show `vtpm` reporting `SHA-256 PCR bank supported: false (TPM enabled: false)` at `05:14:21.951Z`, immediately followed by `domainmgr` refusing to launch SWTPM for app `100306e2-ea38-4695-ae0a-586f786a1802` with `refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` — exactly producing the observed `SWTPM_OWNER=none`. Live SSH confirms the mechanism is identical to prior occurrences: the `vtpm` container (pid 2950) has no `/config` directory in its mount namespace (`ls /proc/2950/root/config` → No such file or directory), so `evetpm.IsTpmEnabled()`'s file-existence check for `device.cert.pem` can never succeed inside that container, while `vaultmgr` (which does have the mount) correctly reports `SHA-256 PCR bank supported: true (TPM enabled: true)` at `05:12:33.144Z` for the very same device. `evetest broker status` shows the broker host moderately loaded (11% CPU, no swap, 72% memory assigned to VMs) with nothing abnormal, ruling out infra contention.

Per `live-ledger.md`, this is the identical, 14+-day-unfixed `TestAppVTPM`/`SWTPM_OWNER=none` regression, first recorded run #168 (2026-12-19) and recurring in effectively every nightly run since (#173, #178, ..., #223, #228, #233 on 2027-01-01) — confirmed live again today with the same mechanism and same `vtpm` container mount-namespace defect. No PR diff was supplied for this investigation.

## [2027-01-01 -- 0.0.0-13.4-stable-b1df551f (run #233)](https://github.com/lf-edge/eve/actions/runs/53091633174)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/233/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000525382s (excluding download) waiting for app "37fa4e30-78cb-421b-ae8e-808ba15a346f" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This is a known, long-recurring issue for this exact test family, with 35 prior matching entries in the ledger dating back to at least run #30 (2026-11-20).

**Root cause**: `flowlog-test-app`'s content tree (`lfedge/evetest-ubuntu-ctr:1.0` from registry `192.168.170.2:5000`) is stuck in `RESOLVING_TAG`. Live device logs show `downloader` issued its OCI `syncOp` tag-resolve call at `05:20:35.045Z`, and that is the last log line ever emitted for that resolve request — no completion, error, or retry through the test's 5-minute timeout (`05:25:35`) and still none at my live check (`05:26:17`, ~5.7 min later). A live `curl` from the device to the same registry's `/v2/` endpoint returns instantly (`http_code=200`, 6ms), ruling out registry/network unavailability — the resolve goroutine itself stalled and never returned, retried, or logged again. `evetest app-info` confirms the app is still live in `RESOLVING_TAG`. `evetest broker status` shows the host moderately loaded (16% CPU, no swap, 71% memory assigned to VMs, 66/72 VMs running) but not overcommitted, ruling out infra contention as the trigger.

This is the identical, long-recurring `RESOLVING_TAG` hang against this same registry affecting the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog` family, recorded in `live-ledger.md` across 35 prior entries dating back to at least run #30 (2026-11-20) and recurring in nearly every nightly run since (most recently run #228, 2026-12-31), each attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. No PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 56b9b22a-6288-4d02-bf73-eddf08ba1a6c found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host load is moderate (11% CPU, no swap), ruling out infra contention. This confirms the finding.

**Root cause**: This is the known, long-recurring `TestAppVTPM`/`SWTPM_OWNER=none` regression, seen in the ledger every nightly run since 2026-12-19 (run #168) through at least #223 (2026-12-30) — 12+ consecutive days unfixed, and confirmed live again today. Device logs show `vtpm` logging `SHA-256 PCR bank supported: false (TPM enabled: false)` followed at `05:08:30.934Z` by `domainmgr` failing to launch SWTPM for app `56b9b22a-6288-4d02-bf73-eddf08ba1a6c` with `refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` — exactly producing the observed `SWTPM_OWNER=none`. Live SSH confirms the mechanism: the `vtpm` container (pid 2942, uid 101) has no `/config` directory in its mount namespace, so `evetpm.IsTpmEnabled()`'s file-existence check for `device.cert.pem` can never succeed there regardless of actual TPM state, while `vaultmgr` (which does have that mount) correctly reports TPM enabled. `evetest broker status` shows the host lightly loaded (11% CPU, no swap), ruling out infra contention. HEAD still carries the same vendored `vtpm`/`evetpm` commits (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) the ledger has attributed this to throughout its run; no PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000828712s (excluding download) waiting for app "b780c740-6917-44a2-b2da-8801b070a8ae" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Registry is reachable instantly (9ms), zedbox process is alive and running, device is idle. This confirms the stall is in the resolve goroutine itself, not network/registry/host issues, consistent with the ledger's documented mechanism.

**Root cause:** `acl-app-1`'s content tree (`87a66f7e-1427-4008-a382-1a24a1dd37cf`, volume `982c7957-4afa-4128-b70c-9dcd2e0f68da`) entered `RESOLVING_TAG` at 05:32:23.539 after `downloader`/`zedbox` issued its OCI tag-resolve call (`manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)`) at 05:32:23.621–626 — that is the last log line ever emitted for that request, with no completion, retry, or error through the 5-minute test timeout and still none at my live check (~05:38). The device is healthy and idle (`uptime` load 0.08/0.23/0.25, `zedbox` alive), and a live `curl` from the device to the exact registry endpoint returns instantly (`200`, 9ms), ruling out registry/network unavailability — the resolve goroutine itself simply stalled. `evetest broker status` shows a lightly loaded host (13% CPU, no swap), ruling out infra contention.

This is a well-known, long-recurring issue: the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against registry `192.168.170.2:5000` dates back to at least run #30 (2026-11-20) and has recurred dozens of times since, most recently on 2026-12-31 (run #228, same run as tonight in the ledger) — each time attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. This is the identical, unrelated mechanism, not a new regression, and it does not share a root cause with the other failures already logged tonight for this same suite (`CREATING_VOLUME`/unpack-stall class). No PR diff was supplied for this investigation, so no RELATED line applies.

## [2026-12-31 -- 0.0.0-13.4-stable-b1df551f (run #228)](https://github.com/lf-edge/eve/actions/runs/52905256082)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/228/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

Host load is light (11% CPU, no swap), ruling out infra contention as a cause.

**Root cause**: This is the known `WatchDeviceInfo` subscribe-after-send race in `dns_test.go`. Live `evetest eve info -t` shows the device's `ZInfoDevice` already in the exact target end state (correct DNS on eth0/eth1/eth2, eth3 with "no DNS server available"), with `lastSucceeded` at `05:27:27Z`. `adam-stdout` confirms EVE POSTed `/info` three times at `05:27:27–05:27:28`, right before the `config-applied` checkpoint logged at `05:27:30Z`, then only normal ~60–70s heartbeat POSTs follow (`05:28:37`, `05:30:47`, `05:31:57`) with no further qualifying update — the test's `WatchDeviceInfo()` subscription starts only after `config-applied`, so it missed the one update and the subsequent 420s `Eventually(...).Should(Receive(...))` legitimately received nothing. This is the identical error signature and mechanism as the `TestDNSFunctionality` failures recorded in the ledger for runs #203 (2026-12-26) and #223 (2026-12-30, yesterday), which traces this race back to run #35 (2026-11-21) — a known, long-recurring test-harness ordering bug, not a product or infra regression. No PR diff was supplied, so no relatedness judgment applies.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x6141226d960
to receive something.
```

##### Claude's conclusion

I have enough evidence now. This matches the exact same known mechanism as prior occurrences.

###### Root cause

This is the identical, long-recurring "DPC cutover race / stale-fallback-masking" mechanism documented for `TestMgmtTrafficRoutedViaApp`'s "firewall restricted, check 1/2" checkpoint. Live evidence: `adam-stdout` shows the `mgmt-via-app-active` checkpoint (06:01:40) was reached via traffic still from EVE's stale direct eth0 IP (`10.60.10.104`), not the app's NATed WAN VIF — eth0 was still up (`ip addr`/evetest status confirm it, with live traffic logged to the controller through 06:01:47 and then total silence once firewall rules restricting the controller to the app's WAN IP took effect). The live `/persist/status/nim/DevicePortConfigList/global.json` shows the real app-routed DPC (static `10.60.20.5`/gw `10.60.20.150` on eth1) still failing as of `06:04:16` with `context deadline exceeded`, `LastSucceeded: 0001-01-01` (never), well past the test's `06:04:40` timeout — so the genuine app-routed path simply hadn't converged in time. `evetest broker status` shows a healthy, lightly-loaded host (9% CPU, no swap), ruling out infra contention.

Per `live-ledger.md`, this is a known, recurring issue at this exact checkpoint, dating back to at least run #35 (2026-11-21) and recurring repeatedly since (e.g. runs referencing the "doomed fallback attempt" / `routing_test.go:1453-1454`). It does not share a root cause with this run's earlier `TestDNSFunctionality` failure (a separate `WatchDeviceInfo` subscribe-after-send race) — that's an unrelated mechanism. No PR diff was supplied, so no relatedness judgment applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.002s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 1568f6d2-6598-4e46-ab26-33f5daa4238e found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This matches exactly today's instance of the identical known regression. I have everything needed.

###### Root cause

This is the same known `TestAppVTPM`/`SWTPM_OWNER=none` regression recurring in every nightly run since 2026-12-19 (run #168), through #173, #178, #183, #188, #193, #198, #203, #208, #213, #218, and #223 (2026-12-30) — confirmed again live today (12+ consecutive days unfixed). Device logs show `vtpm` logging `SHA-256 PCR bank supported: false (TPM enabled: false)` at `05:09:40.451Z`, immediately followed by `domainmgr` failing to launch SWTPM for app `1568f6d2-6598-4e46-ab26-33f5daa4238e` with the identical message: `refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key`. Live SSH confirms the mechanism: the `vtpm` container (pid 2960) has no `/config` directory in its mount namespace (`ls /proc/2960/root/config` → No such file or directory), so `evetpm.IsTpmEnabled()`'s file-existence check for `device.cert.pem` can never succeed inside that container, regardless of the real TPM state. `evetest broker status` shows the host moderately loaded (11% CPU, no swap, 73% memory assigned to VMs) with nothing abnormal, ruling out infra contention. The recent HEAD commits (`b1df551f9`, `702803088`, `cf0d045c1`, `2375faaca`, `6fa27fa9d`) are the same vtpm/evetpm/zedcloud-TLS commits the ledger has already attributed this long-standing regression to; no PR diff was supplied, so no relatedness judgment applies.

## [2026-12-30 -- 0.0.0-13.4-stable-b1df551f (run #223)](https://github.com/lf-edge/eve/actions/runs/52683191517)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/223/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

Host is lightly loaded (11% CPU, no swap), ruling out infra contention.

**Root cause**: This is the known `WatchDeviceInfo` subscribe-after-send race in `dns_test.go`. Live `evetest eve info -t` shows the device's `ZInfoDevice` already in the exact target end state (eth0/eth1/eth2 correct DNS, eth3 with the expected "no DNS server available" error), with `lastSucceeded` at `05:52:34Z` — essentially simultaneous with (just before) the `config-applied` checkpoint logged at `05:52:42Z`. `adam-stdout` confirms EVE POSTed `/info` three times at `05:52:35` right around that checkpoint, then only the normal ~60–70s heartbeat POSTs (`:53:43`, `:54:53`, `:55:53`) with no further ones afterward — i.e. the one qualifying `ZInfoDevice` was published and already consumed before the test's `WatchDeviceInfo()` subscription (which starts only after `config-applied`) came up, so the subsequent `Eventually(..., 420s).Should(Receive(...))` legitimately received nothing.

This is the identical error text/mechanism (`ReceiveMatcher's channel *must* receive something`) as the `TestDNSFunctionality` failure on **run #203 (2026-12-26)**, and the ledger traces this same race back to run #35 (2026-11-21) — a known, long-recurring test-harness ordering bug, not a product or infra regression. No PR diff was supplied, so no relatedness judgment applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 1953ac8d-73d8-41de-a18e-7758cae3980e found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Live logs confirm the exact same mechanism and error text as every prior occurrence.

**Root cause**: This is the known `TestAppVTPM`/`SWTPM_OWNER=none` regression, recurring in every nightly run since 2026-12-19 (run #168), through #173, #178, #183, #188, #193, #198, #203, #208, #213, and #218 (2026-12-29) — at least eleven consecutive days unfixed, confirmed again today. Live SSH shows the `vtpm` container (pid 2952) has no `/config` directory in its mount namespace (`ls /proc/2952/root/config` → No such file or directory), so `evetpm.IsTpmEnabled()`'s file-existence check for `device.cert.pem` can never succeed inside that container. Device logs confirm `vtpm` logging `SHA-256 PCR bank supported: false (TPM enabled: false)` at `05:55:09Z`, immediately followed by `domainmgr` refusing to launch SWTPM for app `1953ac8d-73d8-41de-a18e-7758cae3980e` ("refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key") — exactly producing the observed `SWTPM_OWNER=none`. This is not an infra issue, and the recent commits on HEAD (`b1df551f9`, `702803088`, `cf0d045c1`, `2375faaca`, `6fa27fa9d`) are the same vtpm/evetpm/zedcloud-TLS commits the ledger has already attributed this long-standing regression to; no PR diff was supplied for this investigation, so no relatedness judgment applies.

## [2026-12-29 -- 0.0.0-13.4-stable-b1df551f (run #218)](https://github.com/lf-edge/eve/actions/runs/52452976037)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/218/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 2eae25ab-e7bc-4c2f-a4b5-473eb0501ee0 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Confirmed: identical mechanism to the recurring issue — the `vtpm` container (pid 2946) has no `/config` directory in its mount namespace, so `evetpm.IsTpmEnabled()` always reports the TPM disabled there, regardless of the real TPM state reported elsewhere (e.g. by `vaultmgr`).

**Root cause**: This is the same known regression as before — `vtpm`'s file-existence check for `/config/device.cert.pem` can never succeed inside its own container, so it reports `SHA-256 PCR bank supported: false (TPM enabled: false)` and `domainmgr` refuses to launch SWTPM for the app, producing exactly the observed `SWTPM_OWNER=none`. It's not an infra issue — `evetest broker status`/live device state show nothing abnormal, and nothing in the recent commits (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`, `b1df551f9` — all `vtpm`/`evetpm`/zedcloud-TLS related) touches the `/config` mount for the `vtpm` container itself.

**Known/recurring**: Per `live-ledger.md`, this is the identical `TestAppVTPM`/`SWTPM_OWNER=none` failure recurring every nightly run since **2026-12-19 (run #168)**, through #173, #178, #183, #188, #193, #198, #203, #208, and yesterday's #213 (2026-12-28) — now at least ten consecutive days unfixed, same mechanism confirmed live again today.

No PR diff was supplied for this investigation, so no relatedness judgment applies.

## [2026-12-28 -- 0.0.0-13.4-stable-b1df551f (run #213)](https://github.com/lf-edge/eve/actions/runs/52228169046)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/213/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"QK4XBXLB"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798435232  nanos:798733753}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798435172  nanos:705575947}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798435232  nanos:787988701}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network"  timestamp:{seconds:1798435232  nanos:786651953}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd7"}  storageList:{device:"nbd3"}  storageList:{device:"nbd5"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd11"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd12"}  storageList:{device:"nbd2"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd0"}  storageList:{device:"nbd10"}  bootTime:{seconds:1798434661}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-b1df551f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"f8ef9448-9f35-4012-8efe-b9ff4e214796"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-28T05:11:39.350311846Z"  lastRebootTime:{seconds:1798434699  nanos:350311846}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798434785  nanos:21866558}  lastSucceeded:{seconds:1798435232  nanos:798913863}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798435232  nanos:798733753}}  usage:PhyIoUsageMgmtOnly  networkUUID:"9a479015-46a9-409b-89ad-94d1038ed253"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798435172  nanos:705575947}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"26340aab-cd77-4e27-a50b-cf88a53e2574"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798435232  nanos:787988701}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"49a8a7ec-be25-4367-abfb-fcd25f11acba"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network"  timestamp:{seconds:1798435232  nanos:786651953}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"2619f36b-aeac-4917-a6cc-f0db984bf9a1"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798434771  nanos:286701886}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xe3|\xaa\x11\xddz\x84oCZ\x8d\xf3'\xa1\xfb\xe1\x07\xf8\xbe\xebD\xc45\xc0\x9b\x0c>\x82`g\xfek"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

Host is moderately loaded (17% CPU, no swap, 72% memory assigned to VMs) but not overcommitted — this doesn't look like an infra-contention cause.

###### Root cause

This is the same recurring `eth2` DNS-cache bug seen before: `evetest eve info -t` shows eth2's `ZInfoDevice`/DPC stuck on `interface eth2: no DNS server available` continuously from `05:13:21Z` through my live check at `05:20:32Z` (`LastSucceeded: 0001-01-01`, i.e. never succeeded), while eth0/eth1 succeed normally and eth3 fails with its expected "different network" error — exactly the four-port pattern the test asserts against, with only eth2 anomalous. Live SSH confirms the on-disk DNS config for eth2 is completely correct (`/run/dhcpcd/resolv.conf/eth2.dhcp` → `nameserver 10.35.3.25`, also present in `/etc/resolv.conf`), so this is `nim`'s in-memory per-interface DNS view (`netmonitor.LinuxNetworkMonitor.ifIndexToDNS`/`GetInterfaceDNSInfo` in `pkg/pillar/netmonitor/linux.go`) staying stale/empty for eth2 despite the correct DHCP lease on disk — identical mechanism and log signature to the `TestDNSFunctionality` failures already recorded in `live-ledger.md` for 2026-12-19 (run #168), 2026-12-22 (run #183), and 2026-12-25 (run #198). This is now the fourth occurrence of this specific issue. `git log` shows no recent changes to `netmonitor/linux.go`, `dpcmanager/`, or `zedcloud/send.go` (the only recent commits on this branch touch `vtpm`/`evetpm`/zedcloud-TLS, per the gitStatus), confirming it's unrelated to any recent code change and is a known, unfixed product-level regression rather than an infra or new-test issue.

No PR diff was supplied for this investigation, so no RELATED line.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000323377s (excluding download) waiting for app "8176c9ba-3b28-4044-a66c-8d73f62d5834" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This confirms the pattern exactly matches the ledger's well-documented recurring issue. Device/registry are healthy, host is lightly loaded (10% CPU, no swap), and the stall is specifically in the resolve goroutine itself.

Root cause: `acl-app-1`'s content tree got stuck in `RESOLVING_TAG` and never left it. Live device logs show `downloader` issued its OCI tag-resolve call (`oci syncOp` for `192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0`) at 05:38:23.620–625, and that is the last log line ever emitted for that resolve request — no completion, retry, or error logged through the 5-minute test timeout (05:43:23) and still none as of my live check (05:44:08, ~5.5 min later). The device is healthy and idle (load average 0.10–0.36), and a live `curl` from the device to the exact same registry endpoint returns instantly (`http_code=200`, 5ms), ruling out registry/network unavailability — the resolve goroutine itself simply stalled and never returned, retried, or logged again. `evetest broker status` shows the host moderately loaded but not oversubscribed (10% CPU, 57/62 VMs, 68% memory), so infra contention doesn't look like the trigger.

This is a known, long-recurring issue per `live-ledger.md`: the identical `RESOLVING_TAG` hang against this same registry for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog`/`TestLocalNetInstanceACLsWithFlowLog` family dates back to at least run #30 (2026-11-20) and has recurred in nearly every nightly run since (including yesterday's run #208, 2026-12-27), each time attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. This is the same mechanism, not a new regression.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app f481e6c1-1e80-42d5-b28f-d6b0d7b2b080 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This confirms live evidence matching the exact known recurring mechanism, and the HEAD commits match what the ledger has attributed it to since it first appeared.

###### Root cause

This is the identical `TestAppVTPM`/`SWTPM_OWNER=none` regression that has recurred every nightly run since 2026-12-19 (run #168), repeating through #173, #178, #183, #188, #193, #198, #203, and now again today — at least nine consecutive days unfixed. Live evidence confirms the exact same mechanism: the `vtpm` container's mount namespace (pid 2954, uid 101) has no `/config` directory, so `evetpm.IsTpmEnabled()`'s file-existence check inside that container can never find `device.cert.pem` and always reports the TPM as disabled. Device logs show the split directly: `vaultmgr` reports `SHA-256 PCR bank supported: true (TPM enabled: true)` at 05:09:00, while `vtpm` independently reports `false (TPM enabled: false)` at 05:11:19, causing `domainmgr` to refuse to launch SWTPM for app `f481e6c1-1e80-42d5-b28f-d6b0d7b2b080` ("refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key") — exactly the observed `SWTPM_OWNER=none`. `evetest broker status` shows the host lightly loaded (12% CPU, no swap), ruling out infra contention. The branch HEAD (`b1df551f9`) still carries the same vendored `vtpm`/`evetpm` commits (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) the ledger has attributed this to since it first appeared; this is a pure repeat of the known product-level regression, not a new issue. No PR diff was supplied in this request, so no relatedness judgment applies.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNI

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup EVE device "edge-dev": failed to apply SDN configuration: 500 got no worker upid - start worker failed
```

##### Claude's conclusion

Nothing useful there since Adam never got a device. This failure happened entirely at the broker/Proxmox level before any EVE device existed, so there's no device-side state to inspect. I have enough evidence now.

###### Root cause

The test failed purely during infrastructure setup, before any EVE device or SDN instance existed: the broker's own log shows the SDN VM image built successfully at 05:11:15, and 150ms later the Proxmox API call to create/start the SDN VM returned `500 got no worker upid - start worker failed` — i.e. `pvedaemon` on the Proxmox host failed to fork a worker process to even begin the VM-creation task. `evetest status` confirms "No EVE devices found" and `evetest broker status` shows the client's `Devices: none`, consistent with the failure occurring before VM creation. The broker (`pve-kratos`) was handling 11 concurrent client sessions at the time, several mid-`SetupDevices`/`TeardownDevices`, with load average 29.15 on 96 cores — a recent burst of concurrent Proxmox API/task activity is a plausible trigger for `pvedaemon` transiently failing to spawn a new worker.

This is the same general failure *class* as a prior ledger entry (`TestBootstrapWithInstaller`, 2026-11-20 run #30) — a Proxmox host-side task/resource-contention failure during concurrent SDN/VM creation — but the specific error differs (storage-lock timeout there vs. worker-spawn failure here), and that single occurrence was over a month ago with no other recurrences in between, so this is not an established recurring issue, just the second observed instance of Proxmox-side setup contention under concurrent load. No PR diff was supplied, so no relatedness judgment applies.

## [2026-12-27 -- 0.0.0-13.4-stable-b1df551f (run #208)](https://github.com/lf-edge/eve/actions/runs/52059936439)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/208/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app c01fc0e1-7ecc-4a72-a324-d4fedec67cc0 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is healthy (10% CPU, no swap), ruling out infra contention. This is clearly not an infra-overload issue — it's the same product bug.

###### Root cause

This is the identical `TestAppVTPM` / `SWTPM_OWNER=none` failure documented repeatedly in `live-ledger.md` as a known, recurring regression dating back to **2026-12-19 (run #168)**, and recurring every single nightly run since (#173, #178, #183, #188, #193, #198, and now today, #203+) — at least eight consecutive days unfixed.

Live evidence from this run confirms the exact same mechanism: the `vtpm` container's rootfs has no `/config` directory (`ls /proc/2950/root/config` → No such file or directory, pid 2950 confirmed as `/usr/bin/vtpm`), so `evetpm.IsTpmEnabled()`'s file-existence check inside that container can never find `device.cert.pem` and always reports the TPM as disabled regardless of actual hardware state. Device `logread` confirms it live: `vtpm` logs `SHA-256 PCR bank supported: false (TPM enabled: false)` at `05:21:33Z` — causing `domainmgr` to refuse to launch SWTPM for app `c01fc0e1-7ecc-4a72-a324-d4fedec67cc0`, producing the observed `SWTPM_OWNER=none`. `evetest broker status` shows the host lightly loaded (10% CPU, no swap), ruling out infra contention as a contributing factor.

The current branch HEAD (`b1df551f9`) still carries the same vendored `vtpm`/`evetpm` commits (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) the ledger has attributed this to since it first appeared on 2026-12-19 — this is purely a repeat occurrence of that known product-level regression, not a new issue.

## [2026-12-26 -- 0.0.0-13.4-stable-b1df551f (run #203)](https://github.com/lf-edge/eve/actions/runs/51900015181)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/203/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

This is the known `WatchDeviceInfo` **subscribe-after-send race** documented repeatedly in `live-ledger.md`.

Live evidence: `evetest eve info -t` shows the device's `ZInfoDevice` already in the exact end state the test waits for — eth0/eth1/eth2 have their expected DNS sets with no error, eth3 has its expected DNS-resolution error — with `lastSucceeded` timestamped `05:14:05Z`, i.e. essentially simultaneous with (fractionally before) the `config-applied` checkpoint logged at `05:14:06Z`. Device-side logs confirm the DPC verify loop then continued running cleanly every ~60s (`timer.port.testinterval`) from `05:14:05` through `05:22:06` with no further state changes, and `adam-stdout` shows no `/info` POST after `05:17:23`, i.e. EVE legitimately stopped publishing new `ZInfoDevice` once nothing changed. Since `dns_test.go` calls `device.WatchDeviceInfo()` only *after* `ApplyConfig`/`config-applied` resolves, the one message carrying the qualifying state was published (and consumed by the harness's confirm-config wait) before the watch subscription started, so the subsequent `Eventually(devUpdates, 420s).Should(Receive(...))` never received *anything* — exactly matching the "ReceiveMatcher's channel must receive something" (zero-message) failure text.

This is a known, recurring issue — identical in mechanism and timing to earlier `TestDNSFunctionality` failures in this same ledger (e.g. the entry at line 1457, "07:19:16Z info vs. 07:19:18Z checkpoint"), and traceable back to run #35 (2026-11-21). It's a latent test-harness ordering bug in `dns_test.go` (the watch is set up after the qualifying info may have already been sent), not a product or infrastructure regression, and it does not share a cause with other failure classes in the ledger (e.g. the `CREATING_VOLUME` unpack-stall-under-oversubscription class).

No PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNIUplinkFlap

##### Failure

```

Timed out after 300.573s.
The function passed to Eventually failed at /evetest/tests/networking/uplink_flap_test.go:352 with:
Unexpected error:
    <*fmt.wrapError | 0x131fec74ada0>: 
    unable to reach app "2e0aef9e-0cc5-4564-9a73-67645d6b1c62" SSH on device "edge-dev": no reachable endpoint among [172.20.21.42:2222]
    {
        msg: "unable to reach app \"2e0aef9e-0cc5-4564-9a73-67645d6b1c62\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.21.42:2222]",
        err: <*errors.errorString | 0x131feb1e8510>{
            s: "no reachable endpoint among [172.20.21.42:2222]",
        },
    }
occurred
```

##### Claude's conclusion

All 8 other tests in this run passed so far — only TestLocalNIUplinkFlap is failing, confirming this is an isolated failure, not a cascading infra issue.

I have enough evidence now to write the root cause.

###### Root cause

**Live evidence**: The test failed in Phase 1 (baseline connectivity check), before any uplink flap was even triggered. `uplink-flap-app` reached `RUNNING` cleanly at 05:49:27, and zedrouter correctly allocated IP `10.1.0.100` for its MAC (`5e:91:cb:6a:a5:02`) and wrote the static DHCP reservation to dnsmasq (confirmed by `inotify`/`read` log entries at 05:49:19.857-.859). However, unlike every other app on this device (which show a full `DHCPDISCOVER→DHCPOFFER→DHCPREQUEST→DHCPACK` sequence in the dnsmasq logs), **no DHCP exchange was ever logged for this app's MAC** — the guest never actually negotiated the lease. This is corroborated live: `ip neigh` on the device shows `10.1.0.100 FAILED` (ARP resolution failure) and the live `AppNetworkStatus` still reports `IPv4Assigned:false` for this adapter 5+ minutes after boot. The iptables DNAT rule (port 2222→10.1.0.100:22) is correctly programmed and even shows 99 real packets hitting it from the harness's repeated SSH probes, but since the guest never owns/ARPs for that address, the kernel correctly reports "no route to host"/timeout for every attempt.

This does **not** share a root cause with earlier failures in this run — all 8 other tests in the suite passed, and `evetest broker status` shows the host only 8% CPU / 68% RAM-assigned with no swap, ruling out infra contention. It also does **not** match the known, ledger-documented mechanism for this same test: the one prior `TestLocalNIUplinkFlap` occurrence (run #188, 2026-12-23) had a *fast, successful* DHCP handshake and failed only due to a benign test-harness timing race (a one-shot guest-IP check racing a few seconds behind the already-completed DHCP). Today's failure is mechanically different and more severe — the guest-side DHCP negotiation itself never happened at all — so this looks like a new failure mode for this test rather than a recurrence of the known issue.

I can't pin down from available evidence *why* the guest never sent a DHCP request (the guest's serial console log goes silent after early kernel boot, with no further output ever flushed, so I can't tell whether the guest's network stack hung, crashed, or simply doesn't log DHCP activity to console — direct interactive guest access would be needed to confirm).

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app ced3d280-afc5-4baf-8a70-a48e7fbd0caa found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Confirmed: identical live evidence to the ledger's description, and the current branch HEAD (`b1df551f9`) still contains the same vendored commits (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) the ledger has been attributing this to since 2026-12-19.

**Root cause:** The `vtpm` container's rootfs has no `/config` directory (confirmed live: `ls /proc/2945/root/config` → No such file or directory, pid 2945 = `/usr/bin/vtpm` running as uid 101), so `evetpm.IsTpmEnabled()`'s file-existence check inside that container can never find `device.cert.pem` and always reports TPM disabled, regardless of actual hardware TPM state. Live logs show the split directly: `vaultmgr` reports `SHA-256 PCR bank supported: true (TPM enabled: true)` at 05:18:05 while `vtpm` independently reports `false (TPM enabled: false)` at 05:19:06 — causing `domainmgr` to refuse to launch SWTPM for the app, producing the observed `SWTPM_OWNER=none`.

This is the same root cause as earlier `TestAppVTPM` failures in this same run (per the ledger entry already present for this run), and it's a known/recurring issue dating back to the nightly run on **2026-12-19** (run #168), repeating every day since (#173, #178, #183, #188, #193, and now today) — six consecutive days unfixed. No PR diff was given in this request, so no RELATED line.

## [2026-12-25 -- 0.0.0-13.4-stable-b1df551f (run #198)](https://github.com/lf-edge/eve/actions/runs/51728445350)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/198/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.1"  serialNumber:"U3OUQ8GM"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798175996  nanos:817888441}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1798175936  nanos:723137835}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798175996  nanos:808523767}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving"  timestamp:{seconds:1798175996  nanos:807167360}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd2"}  storageList:{device:"nbd6"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd14"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{device:"nbd9"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd1"}  storageList:{device:"nbd8"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd0"}  bootTime:{seconds:1798175488}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-b1df551f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"3ef959fc-826a-4ade-bb22-e567e20b8fbc"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-25T05:12:03.47113797Z"  lastRebootTime:{seconds:1798175523  nanos:471137970}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1798175612  nanos:860836848}  lastSucceeded:{seconds:1798175996  nanos:818066082}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798175996  nanos:817888441}}  usage:PhyIoUsageMgmtOnly  networkUUID:"c94f1b39-4235-43ef-bb8d-a72aadaa65e5"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1798175936  nanos:723137835}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"6eb06a01-d05c-4778-88fa-a8753d9b1ce2"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1798175996  nanos:808523767}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"310f3056-b9db-4dad-95fa-3508fa288f94"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving"  timestamp:{seconds:1798175996  nanos:807167360}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"aafb1fee-607d-4ce2-b81f-1f4dfa6cebfb"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1798175596  nanos:490816709}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"x\xca\xcbr\x8a\xf6#\xe7l\xc3x4\x86\xee\x13O@\xb1!\x8aђm\xb2.\xe90\xd3\xddԲ\x80"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1798175597  nanos:359593527}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

Host is healthy (15% CPU, no swap, plenty of memory/storage) — ruling out infra overload as the cause.

###### Root cause

Live evidence shows `TestDNSFunctionality` is correctly satisfied on eth0, eth1 (both DPC `LastSucceeded` updating every cycle), and eth3 fails as the test intentionally expects (`skipped nameserver 10.35.1.25: DNS server is from a different network`). The anomaly is **eth2**: it has never once succeeded (`LastSucceeded: 0001-01-01`), repeating `"interface eth2: no DNS server available"` every ~60s continuously from 05:13 through my live check at 05:21:57 — despite the on-disk DNS config for eth2 being completely correct (`/run/dhcpcd/resolv.conf/eth2.dhcp` → `nameserver 10.35.3.25`, also present in `/etc/resolv.conf`). This means nim's in-memory/propagated per-interface DNS view for eth2 is stuck empty while the on-disk resolv.conf is fine — the same symptom as a previously-diagnosed bug in `pkg/pillar/netmonitor/linux.go`'s `GetInterfaceDNSInfo`/`ifIndexToDNS` cache.

This is a **known, recurring, intermittent issue** per `live-ledger.md`: the identical "eth2 stuck on `no DNS server available` / `LastSucceeded: 0001-01-01` despite correct on-disk resolv.conf" signature for this same `TestDNSFunctionality` check was first seen 2026-12-19 (run #168) and recurred 2026-12-22 (run #183). Today's failure is now the third occurrence of this specific mechanism (it did not recur on 2026-12-20, 2026-12-21, or 2026-12-23/24, where `TestDNSFunctionality`/`TestDeviceConnectivitySuite` failed via different mechanisms instead). It does not share a root cause with other failures in this run (none reported yet). No PR diff was supplied for this investigation.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 4dbf7982-b60a-45a7-823f-79ab8f120ea5 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Confirmed: pid 2945 is the actual `vtpm` process, and its mount namespace has no `/config` directory — exactly the structural defect described in the ledger for this known regression.

This is the same root cause documented in the ledger for every nightly run since 2026-12-19 (runs #168, #173, #178, #183, #188, and yesterday's #193): the `vtpm` container's rootfs has no `/config` mount, so `evetpm.IsTpmEnabled()`'s file-existence check (looking for `device.cert.pem`) inside that container can never see the TPM as enabled, regardless of hardware TPM state. Live device logs here show the identical sequence: `vaultmgr` correctly reports `SHA-256 PCR bank supported: true (TPM enabled: true)` at 05:13:46, but `vtpm` independently reports `SHA-256 PCR bank supported: false (TPM enabled: false)` at 05:15:39, causing `domainmgr` to refuse the sealed legacy disk key and never launch SWTPM for app `4dbf7982-b60a-45a7-823f-79ab8f120ea5` — exactly the `SWTPM_OWNER=none` the test observes. The current branch HEAD still carries the same vendored `vtpm`/`evetpm` commits from 2026-12-18 (`6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) that the ledger has attributed this to since it first appeared; this is now the sixth consecutive day of this unfixed regression, with only an unrelated zedcloud TLS commit (`b1df551f9`) added since.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00036024s (excluding download) waiting for app "cd329c87-e25e-4a6b-b4db-dc16ba37020a" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Device is healthy and idle, confirming this isn't a resource-starvation issue on the device itself.

###### Root cause

`acl-app-1` (`cd329c87-e25e-4a6b-b4db-dc16ba37020a`) entered `RESOLVING_TAG` at 05:14:16 and never left it — live logs show `zedagent` still logging `FileLocation is empty`/`ActiveFileLocation is empty` for its volume (`b2abf5e8-45ad-4a6d-9d3c-7a7b61afc0a0`) every 10-15s continuously through the 5-minute test timeout (05:19:16) and still ongoing at my live check (05:20:47+), with no further completion/retry/error ever logged for the OCI tag-resolve. The device itself is healthy and idle (`uptime` load 0.39/0.33/0.29, 15 min uptime), and `evetest broker status` shows the host lightly loaded (18% CPU, no swap, 72% VM memory), ruling out infra contention. The earlier tests in this same suite run (`TestSwitchNI`, `TestSwitchNetInstanceACLs`) both passed, so this is an isolated stall, not a cascading failure.

This is a well-known, long-recurring issue in `live-ledger.md`: the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against registry `192.168.170.2:5000` dates back to at least run #30 (2026-11-20), has recurred in nearly every nightly run since, and was seen as recently as 2026-12-23 (run #188) and 2026-12-22 (run #183) — each time attributed to a transient stall in the `downloader`'s OCI tag-resolve goroutine that never returns, retries, or logs again, with the stall-detector (`maxStalledTime`, default 600s) structurally unable to fire before the test's fixed 5-minute timeout. This matches that exact signature. No PR diff was provided for this investigation.

## [2026-12-24 -- 0.0.0-13.4-stable-b1df551f (run #193)](https://github.com/lf-edge/eve/actions/runs/51513776170)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/193/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3412eb17b20
to receive something.
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same "DPC cutover race / budget too tight" issue seen in this run's ledger history. Phase 4 applied the new mgmt DPC (static `10.60.20.5`/gw `10.60.20.150` on eth1, routed through `mgmt-gw-app`'s NAT) at `05:43:21.220`, and the test's 180s wait expired at `05:46:21.669`. Reading `/persist/status/nim/DevicePortConfigList/global.json` live on the still-paused device shows that DPC entry progressed `State:2 (FAIL, LastFailed 05:43:53)` → `State:3 (SUCCESS, LastSucceeded 05:47:09)` — i.e. it took ~3m48s from application to final convergence, roughly 48s past the test's 3-minute budget, so the metrics round-trip genuinely had no chance to land in time. `ip route`/`ip rule` on the device now show the new DPC correctly active and routing default traffic via `10.60.20.150` on eth1, confirming it did eventually converge, just too late.

This is the identical, long-recurring mechanism documented in `live-ledger.md` for this exact test/checkpoint ("mgmt path migrated to the gateway app"), dating back to at least run #35 (2026-11-21), and recurring in run #101 (2026-12-04), run #111 (2026-12-06), and most recently yesterday's run #188 (2026-12-23) — each time the new DPC takes roughly 4 minutes to converge/fail, exceeding the fixed 180s test timeout. It does not share a root cause with any other failure from this run; no PR diff was supplied for this investigation.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 74124c79-0835-4f01-b8a2-2c765373df86 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This confirms it: the `vtpm` container's rootfs has no `/config` mount at all (only `persist`, `run`, `dev`, etc.), so `evetpm.IsTpmEnabled()`'s file-existence check against `/config/device.cert.pem` can never see the TPM as enabled inside that container, regardless of the actual hardware TPM state.

**Root cause:** Confirmed live and matches the ledger exactly. At 05:09:34.514 the device logs `vtpm| SHA-256 PCR bank supported: false (TPM enabled: false)`, which immediately causes `domainmgr` to log `refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` and never launch SWTPM for app `74124c79-0835-4f01-b8a2-2c765373df86` — exactly the `SWTPM_OWNER=none` the test observes. I inspected the live `vtpm` process's mount namespace (pid 2952) directly and confirmed it has no `/config` directory at all (unlike the host/shim namespace, which does), so the `vtpm` service's TPM-enabled probe always short-circuits to false — it's structurally unable to see the TPM as enabled. This is the same known, recurring issue the ledger has tracked daily since 2026-12-19 (runs #168, #173, #178, #183, and now this run), attributed to the `vtpm`/`evetpm` commits vendored into `13.4-stable` on 2026-12-18 (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) — all of which remain at or near HEAD of this branch (only `b1df551f9`, an unrelated zedcloud TLS change, is newer). This is the fifth consecutive day of this unfixed regression.

## [2026-12-23 -- 0.0.0-13.4-stable-70280308 (run #188)](https://github.com/lf-edge/eve/actions/runs/51251991540)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/188/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```
timed out after 5m0.000376568s (excluding download) waiting for app "a9032a66-5d59-46b9-be45-4bee5f42aac7" () on device "edge-dev" to reach RUNNING state (last state: INVALID)
```

##### Claude's conclusion

###### Root cause

Live evidence: `evetest eve collect-info` and `evetest eve ssh` both fail right now with "failed to detect any IP address for EVE device edge-dev", and pinging the device's eth0/eth1 management IPs (172.30.0.123, 172.30.1.42) directly from the SDN gets 100% packet loss — the device (state `SUSPECT`) is completely network-isolated, not merely slow. The EVE console log pinpoints the trigger: at 05:14:02–05:14:07, right as the test's phase 4 (`local-ni` network-instance + `dns-test-app` creation) kicked in, zedrouter's NI reconciler tore down and renamed *all four* physical interfaces (`keth0..keth3 → eth0..eth3`, each briefly "left promiscuous mode"), not just the one port (`ethernet1`) the new NI actually uses. From that instant the device has continuously logged "Have 0 total ports... Have no currently working DevicePortConfig... No management ports passed test" every diag cycle through my live check at 05:22 — 8+ minutes and still ongoing, with no recovery attempt succeeding — which is why `volumemgr` could never resolve the app's image ("No IP management port addresses with cost <= 0") and why the app stayed stuck unresolved, reported by the harness as last state `INVALID`. The console shows no kernel panic or reboot during this window, so the guest itself is alive but its network stack never re-acquired any interface/DHCP after that reconfig — this is a genuine, sustained connectivity loss, not infra overload (broker is only 22% CPU / 73% memory, no swap).

This is a more severe variant of a known, recurring pattern in `live-ledger.md`: entries for `TestAccessVLANs`/`TestControllerFaultsSuite` describe the same "boot-time networking race — `No IP management port addresses with cost <= 0`" symptom following NI creation, but in every prior ledger instance it self-cleared within 1–2 minutes; here it never recovered at all through an 8+ minute window and is still broken live. No exact match for "all four ports torn down simultaneously by a single-port NI creation, never recovering" appears in the ledger, so this specific manifestation looks new, though it shares the same underlying mechanism class. I can't determine from available evidence why recovery didn't happen this time (the device log stream is dominated/truncated by extremely verbose per-packet pcap debug logging that caps out well before reaching this window, and the device is now unreachable for further live digging).
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x20d73a1c4d20
to receive something.
```

##### Claude's conclusion

Host is healthy (38% CPU, no swap, only 2 sessions), ruling out infra contention.

###### Root cause

Live evidence confirms the well-known "DPC cutover race / budget too tight" for `TestMgmtTrafficRoutedViaApp`. At `05:52:29`, phase 4 applied the new mgmt DPC (static `10.60.20.5`/gw `10.60.20.150` on eth1, routed through `mgmt-gw-app`'s NAT) and started the 180s wait, which timed out at `05:55:30`. The live `/persist/status/nim/DevicePortConfigList/global.json` on the still-paused device shows that DPC is `State:2` (FAIL), `LastSucceeded: never`, with `LastFailed: 05:56:27` — "context deadline exceeded" via eth1 src `10.60.20.5` — i.e. it took ~3m58s to even declare failure, almost 4 minutes past the test's 180s budget, so the genuine app-routed metrics round-trip never had a chance to complete in time. Device state has since degraded from ONLINE to SUSPECT (`05:57:51`), consistent with the DPC still not having converged.

This is the same long-recurring issue in `live-ledger.md`: the "DPC cutover race / budget too tight" class for this test dates back to at least run #35 (2026-11-21), and this exact checkpoint wording ("mgmt path migrated to the gateway app") previously tripped in run #101 (2026-12-04) and run #111 (2026-12-06) with an identical mechanism (new DPC genuinely takes ~4 minutes to fail/converge, well over the 180s budget). It does not share a root cause with this run's earlier `TestDNSFunctionality` failure (NI-reconciler interface-teardown/no-recovery), which is a distinct mechanism.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.001328789s (excluding download) waiting for app "fc19237f-3934-4f0c-b8b4-465e04e4574e" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker is healthy (11% CPU, no swap, 72% VM memory, plenty of storage) — not overcommitted. This confirms the issue is not infra contention.

**Root cause:** `flowlog-test-app` (`fc19237f-3934-4f0c-b8b4-465e04e4574e`) never left `RESOLVING_TAG`. Live device logs show `downloader` issued its OCI tag-resolve call for `192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0` at 05:21:41.282–288 (`manifestsDescImg(...)`), and no further activity for that resolve request appears in the logs through the 5-minute timeout and up to my live check (device time 05:27:04, >5 min later) — `zedagent` is still logging `FileLocation is empty`/`ActiveFileLocation is empty` for the associated volume every ~15s. The device itself is healthy and idle, and a live `curl` from the device to the same registry endpoint returns instantly (`http_code=200`, 5ms), ruling out registry/network unavailability. `evetest broker status` shows the host lightly loaded (11% CPU, no swap, 72% VM memory committed, ample storage), ruling out infra contention too — the resolve goroutine itself simply stalled and never returned, retried, or logged again.

This is the exact same signature documented repeatedly in `live-ledger.md` for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against this same registry — a known, long-recurring issue dating back to at least run #30 (2026-11-20), and seen in every one of the last several nightly runs including yesterday (2026-12-22, run #183) and the day before (2026-12-21, run #178), each time attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. No PR diff was supplied for this investigation, so no RELATED line applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 35704cf4-7b29-4df3-8517-18327bd172c7 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This confirms the exact mechanism from the ledger live, on top of the timing evidence already gathered.

**Root cause:** This is the fourth consecutive daily recurrence of a known, recurring issue first seen 2026-12-19 (run #168), repeated 2026-12-20 (#173), 2026-12-21 (#178), and 2026-12-22 (#183). Live device logs show `vaultmgr` (zedbox) correctly probed the TPM at 05:23:48 and got `SHA-256 PCR bank supported: true (TPM enabled: true)`, but the separate `vtpm` service process probed independently at 05:24:50.792 and got `SHA-256 PCR bank supported: false (TPM enabled: false)`, causing `domainmgr` to log `refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` and never start SWTPM for app `35704cf4-7b29-4df3-8517-18327bd172c7` — exactly the `SWTPM_OWNER=none` the test observes. I confirmed live on the device that `/config` (where `device.cert.pem`/`device.key.pem` live, the file-existence check behind `evetpm.IsTpmEnabled()`) does not exist inside the `vtpm` container, so that probe can never see the TPM as enabled and always short-circuits to "no SHA-256 bank," regardless of the TPM's real state. This traces to the `vtpm`/`evetpm` commits vendored into `13.4-stable` on 2026-12-18 (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`), which remain HEAD of this branch — the regression is still unfixed.

## [2026-12-22 -- 0.0.0-13.4-stable-70280308 (run #183)](https://github.com/lf-edge/eve/actions/runs/50976912000)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/183/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"E3HA0TOZ"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1797917238  nanos:676450844}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1797917298  nanos:804406625}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797917298  nanos:794806913}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1797917298  nanos:793725701}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd2"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd1"}  storageList:{device:"nbd14"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd4"}  storageList:{device:"nbd6"}  storageList:{device:"nbd10"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd8"}  storageList:{device:"nbd11"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/config"  total:1}  storageList:{mountPath:"/"  total:3908}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/certs"}  bootTime:{seconds:1797916798}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-70280308-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"5820d2cb-3302-497b-86fa-e32c0abf774a"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-22T05:20:39.093909441Z"  lastRebootTime:{seconds:1797916839  nanos:93909441}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797916920  nanos:748861579}  lastSucceeded:{seconds:1797917298  nanos:804546022}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1797917238  nanos:676450844}}  usage:PhyIoUsageMgmtOnly  networkUUID:"3217eb1a-1b35-468a-bfd9-6f27acf97224"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1797917298  nanos:804406625}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"d91fbceb-5265-46a7-b2a2-a9df83ca4056"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797917298  nanos:794806913}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"3b253142-c0eb-4b58-947f-a888a598a112"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1797917298  nanos:793725701}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"da75e2c2-59f5-4786-92c5-d39bd02ae0a7"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797916912  nanos:449963051}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"l\x94G\xd7e\xed\xa91\n\x98y\x03\x80\xaf\xd3\xf0w\x8f\xf3\xd83~\x84>\x84\xa0\xcb\xfd\xe9\xadX\x9b"  sha_tls_root_ca:"l\x94G\xd7e\xed\xa91\n\x98y\x03\x80\xaf\xd3\xf0w\x8f\xf3\xd83~\x84>\x84\xa0\xcb\xfd\xe9\xadX\x9b"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

Host is moderately loaded (28% CPU, load ~25-33 on 96 CPUs, no swap, 75% VM memory committed) but not unhealthy, so this doesn't look like infra overload causing the stall.

I have enough evidence to write the conclusion.

**Root cause:** `TestDNSFunctionality` expects all four ports to have working DNS except eth3 (intentionally misconfigured), but live device logs show `eth2` has never once succeeded a connectivity check since boot — its `DevicePortConfigList` entry shows `LastSucceeded: 0001-01-01` continuously, repeating `"interface eth2: no DNS server available"` every ~60s from `05:20:50` through `05:29:18` (still ongoing at the time of this investigation, device clock `05:29:49`), while eth0/eth1 both show non-zero `LastSucceeded` timestamps. This happens despite the correct DHCP-provided DNS config being present and correct on disk for eth2 right now (`/run/dhcpcd/resolv.conf/eth2.dhcp` → `nameserver 10.35.3.25`, also reflected in `/etc/resolv.conf`), meaning nim's in-memory view of eth2's DNS servers is stuck empty/stale rather than the on-disk config being wrong. The responsible code is `pkg/pillar/netmonitor/linux.go`'s `GetInterfaceDNSInfo`/`ifIndexToDNS` cache (checked live): it only caches once `resolv.conf` is observed to exist and parses successfully, with refresh normally coming from an `fsnotify` watch on the dhcpcd resolv.conf directory or interface add/delete — for eth2 specifically something in that path left the cached/propagated DNS state empty/stale, matching the exact "stuck empty regardless of correct on-disk resolv.conf" symptom.

This is the same signature already recorded in `live-ledger.md` for 2026-12-19 (run #168) — `TestDeviceConnectivitySuite/TestDNSFunctionality` failing with `eth2` perpetually showing "no DNS server available" and `LastSucceeded: 0001-01-01`, attributed there to the same `nim`/`GetInterfaceDNSInfo` per-interface DNS cache mechanism. It did not recur on 2026-12-20 or 2026-12-21 (those days' `TestDNSFunctionality`-adjacent failures were different mechanisms), so this is a known, recurring but intermittent issue, now on its second occurrence, first seen 2026-12-19.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.001075526s (excluding download) waiting for app "4a899a94-d297-4f11-aa61-0d1789f3929d" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`TestFlowLog`'s app `4a899a94-d297-4f11-aa61-0d1789f3929d` (flowlog-test-app) never left `RESOLVING_TAG`. Live device logs show `downloader` issued its one and only `oci syncOp`/`manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` resolve call at 05:38:25.304–305, and zedagent published the volume into `RESOLVING_TAG` at 05:38:25.331 — there is no further log activity for that resolve request through the 5-minute timeout and up through my live check (~05:44), with `FileLocation`/`ActiveFileLocation` staying empty the whole time. The device itself is healthy and idle (`uptime` load average 0.21/0.31/0.42, 6.7GiB free, no swap), and a live `curl` from the device to the same registry (`http://192.168.170.2:5000/v2/`) returns instantly (200, 0.01s) — ruling out registry/network unavailability. `evetest broker status` shows the host moderately loaded (12% CPU, 74/80 VMs, 75% memory) but not overcommitted, so infra contention doesn't look like the trigger either. The resolve goroutine itself simply stalled and never returned, retried, or logged again.

This is the exact same signature documented repeatedly in `live-ledger.md` for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against this same registry — a known, long-recurring issue dating back to at least run #30 (2026-11-20), seen again as recently as yesterday's run #178 (2026-12-21), each time attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. This is not related to the vtpm/evetpm commits at this branch's HEAD (`cfc606693`..`702803088`) — those only affect TPM/SWTPM code paths, unrelated to OCI image resolution.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.004s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app e2f65a56-edf3-43ed-88e2-8a16b00f9040 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This confirms the exact same mechanism as the previous occurrences: `/config` (and thus `device.cert.pem`/`device.key.pem`) does not exist inside the `vtpm` container, so `IsTpmEnabled()` can never return true there, making the `vtpm` service's own PCR-bank probe always report `false` regardless of the TPM's real state — contrasted here with `vaultmgr` (zedbox) correctly reporting `SHA-256 PCR bank supported: true` at 05:07:54.

I have enough to write the conclusion.

**Root cause:** This is the same known, recurring issue first seen on 2026-12-19 (run #168), repeated on 2026-12-20 (run #173) and 2026-12-21 (run #178) — this is its fourth consecutive daily occurrence with an identical signature and mechanism. Live device logs show `vaultmgr` (zedbox) correctly probed the TPM at 05:07:54 and got `SHA-256 PCR bank supported: true (TPM enabled: true)`, but the separate `vtpm` service process probed independently at 05:10:06.477 and got `SHA-256 PCR bank supported: false (TPM enabled: false)`, causing `domainmgr` to refuse the legacy sealed disk key and never start SWTPM for app `e2f65a56-edf3-43ed-88e2-8a16b00f9040` — exactly the `SWTPM_OWNER=none` the test observes. I confirmed the mechanism directly on the live `vtpm` container: `/config` (where `device.cert.pem`/`device.key.pem` live, the file-existence check behind `IsTpmEnabled()`) does not exist inside that container, so the probe can never see the TPM as enabled and always short-circuits to "no SHA-256 bank." This traces to the `vtpm`/`evetpm` commits vendored into `13.4-stable` on 2026-12-18 (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`), which are still the HEAD of this branch today — the regression they introduced remains unfixed. The broker is moderately loaded (35% CPU, 80% VM memory committed, no swap) but that's unrelated to this failure, which is a deterministic code-path issue, not infra contention.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00106456s (excluding download) waiting for app "6cd35010-02e4-4699-9c2c-a417ab34d5bc" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

That's enough; I have sufficient live evidence without digging further into goroutine internals.

###### Root cause

`acl-app-1` (`6cd35010-02e4-4699-9c2c-a417ab34d5bc`) is stuck in `RESOLVING_TAG` because the OCI tag-resolve for `192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0` stalled inside `zedbox`/`downloader`: the last log line for that resolve is `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` at 05:45:19.749, with nothing — no completion, retry, or error — logged for it through the test's 5-minute timeout and up to my live check (~05:51). The device is healthy and idle (`uptime` load average 0.16/0.38/0.44, `zedbox` process alive and running normally), and a live `curl` from the device to that exact registry endpoint returns in 7ms (`http_code=200`), ruling out registry/network/host contention as the cause — this is a stalled resolve goroutine that never returned.

This is the identical signature, against the identical registry/image, as `TestSwitchNetInstanceACLsWithFlowLog` failures recorded in `live-ledger.md` for the two preceding nightly runs (2026-12-21 run #178 and 2026-12-20 run #173), both attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout — and the ledger traces this same `RESOLVING_TAG`/resolve-stall pattern for this test family back to 2026-11-20 (run #30). This is therefore a known, long-recurring issue, not a new regression, with no evidence tying it to the vtpm/evetpm changes (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) that are HEAD of this branch.

## [2026-12-21 -- 0.0.0-13.4-stable-70280308 (run #178)](https://github.com/lf-edge/eve/actions/runs/50731925094)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/178/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 5e1fb445-a979-44bd-9928-8f54de357617 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

###### Root cause

This is the same known issue first seen on 2026-12-19 (run #168) and repeated on 2026-12-20 (run #173), now recurring a third consecutive day. Live device logs show `vtpm` logged a single probe at `05:08:55`: `"TPM is available, starting SWTPM with state encryption"` immediately followed by `"SHA-256 PCR bank supported: false (TPM enabled: false)"`, which made `domainmgr` refuse the legacy sealed disk key (`refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key`) and never start an SWTPM instance for app `5e1fb445-a979-44bd-9928-8f54de357617` — exactly what the test observes as `SWTPM_OWNER=none`.

I went a step further than the prior two writeups and confirmed the actual mechanism directly on the live vtpm container: `ctr -n services.linuxkit task exec ... vtpm` shows `/config/device.cert.pem` does not exist inside that container, and its `mountinfo` has no `/config` bind mount at all (only an overlay root plus dev/proc/sys). Since `evetpm.IsTpmEnabled()` is a pure file-existence check on `/config/device.cert.pem`/`device.key.pem`, it can never return `true` inside the vtpm container — so `pcrBankSHA256Probe` always short-circuits to "no SHA-256 bank" without ever querying the actual TPM, and the new serialized-probe caching logic (vendored in `cf0d045c1`/`702803088`) locks that wrong answer in for the life of the vtpm process, permanently poisoning every subsequent vTPM launch.

This traces directly to the `vtpm`/`evetpm` commits vendored into `13.4-stable` on 2026-12-18 (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) — these are also the HEAD of this branch today, so the regression they introduced hasn't been fixed yet. It's a known, recurring issue dating from 2026-12-19, and this is its third consecutive occurrence with an identical signature and mechanism.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.00104567s (excluding download) waiting for app "26ef1f90-f5a8-4310-a432-168c422e936a" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `acl-app-1` (`26ef1f90-f5a8-4310-a432-168c422e936a`) never advanced past `RESOLVING_TAG`. Live device logs show `downloader` issued its last `oci syncOp`/`manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` resolve call at 05:26:50.998–05:26:51.002, and zedagent published the app into `RESOLVING_TAG` at 05:26:51.304 — no further log activity for that resolve request through the 5-minute timeout and up to my live check (~05:35). The device itself is healthy and idle (`uptime` load average 0.36/0.32/0.34), and a live `curl` from the device to the same registry endpoint returns promptly (0.29s), confirming the registry is reachable — the resolve goroutine itself simply stalled and never returned, retried, or logged again.

This is a known, long-standing recurring issue per `live-ledger.md`: the identical `RESOLVING_TAG` hang against the same registry for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family has been recorded repeatedly since 2026-11-20 (run #30), each time attributed to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout — this is at least the sixth recorded occurrence of this exact pattern (and specifically for this test, a repeat of the identical failure seen earlier in this same run/suite, per lines 874-888 of the ledger). The broker shows a moderately loaded but not oversubscribed host (10% CPU, 65/70 VMs, 70% memory), so environment contention doesn't appear to be the trigger here. No PR diff was provided for this investigation, so no RELATED verdict applies.

## [2026-12-20 -- 0.0.0-13.4-stable-70280308 (run #173)](https://github.com/lf-edge/eve/actions/runs/50583570589)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/173/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app bca9ff40-adfd-4286-8ef9-e03fd6799e12 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is healthy (17% CPU, no swap, 73% memory committed but not swapping) — ruling out infra contention as the cause here.

###### Root cause

This is a repeat, with a new app UUID, of the exact failure already recorded in `live-ledger.md` for yesterday's run (#168, 2026-12-19), first seen there. Live evidence confirms the same mechanism: `vaultmgr`/zedbox probes the TPM at 05:13:32 and sees `SHA-256 PCR bank supported: true`, but the separate `vtpm` service process runs its own independent probe at 05:15:45 — just before app `bca9ff40-adfd-4286-8ef9-e03fd6799e12`'s launch — and gets `SHA-256 PCR bank supported: false (TPM enabled: false)`. `domainmgr` then logs `Failed to setup vTPM ...: refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key`, so the SWTPM instance never starts, which is exactly what the test observes as `SWTPM_OWNER=none`.

This is the same bug flagged yesterday: the fail-fast guard added in commit `6fa27fa9d` (vendored into `13.4-stable` on 2026-12-18) is working as intended (refusing rather than silently misusing a legacy key), but it exposes a pre-existing, independent problem — the `vtpm` container's `IsTpmEnabled()`/PCR-bank probe reads a stale/inconsistent view of TPM state shortly after onboarding, differing from zedbox's own (correct) probe. Since this is the second occurrence in as many nightly runs with an identical signature and mechanism, this is now a known, recurring issue dating from 2026-12-19 (run #168), not a new one-off.

No PR diff was supplied for this investigation, so no RELATED line.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.001646454s (excluding download) waiting for app "0a1d3fc0-cbbf-45c2-8a46-0a864ef1a4df" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`acl-app-1`'s content tree (`0d496386-b500-4eb3-8eb3-4d98ccc20040`) never advanced past `RESOLVING_TAG`. Device logs show `downloader` issued the `oci syncOp`/`manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0)` resolve call at 05:38:40.123, and it is the last log line ever emitted for that resolve request — no completion, retry, or error logged through the 5-minute timeout and up through my live check at 05:44. The device itself is healthy and idle (`load average 0.22/0.36/0.34`, no CPU/IO pressure), and a live `curl` from the device to the exact same registry endpoint returns promptly (0.29s), confirming the registry is reachable and fast — the resolve goroutine itself simply stalled and never returned.

This is the identical signature documented repeatedly in `live-ledger.md` for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against this same registry, tracing back to 2026-11-20 (run #30), and attributed each time to `downloader`'s stall-detector (`maxStalledTime`, default 600s) being structurally unable to fire before the test's fixed 5-minute timeout. It's at least the fifth recorded occurrence of this exact pattern, making this a known, long-standing recurring issue rather than a new regression. Earlier in this same run, two other tests in this suite (`TestFlowLog`, `TestSwitchNetInstanceACLs` — see ledger lines ~578/719) hit the same `RESOLVING_TAG` stall; this failure plausibly shares that same transient OCI-resolve-stall root cause, though each occurrence is a distinct stalled goroutine instance.

No PR diff was provided for this investigation, so no RELATED verdict applies.

## [2026-12-19 -- 0.0.0-13.4-stable-70280308 (run #168)](https://github.com/lf-edge/eve/actions/runs/50446319771)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/168/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"UHOSRM3C"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1797658181  nanos:642921460}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1797658241  nanos:763054981}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797658241  nanos:754835599}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1797658241  nanos:753792254}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd6"}  storageList:{device:"nbd1"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd15"}  storageList:{device:"nbd14"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd11"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd4"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd0"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd2"}  storageList:{device:"nbd10"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/hostfs"  total:267}  bootTime:{seconds:1797657672}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-70280308-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"5f28aac8-e766-4b95-a39f-855217c263cb"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-19T05:21:47.446282198Z"  lastRebootTime:{seconds:1797657707  nanos:446282198}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797657797  nanos:211126046}  lastSucceeded:{seconds:1797658241  nanos:763142358}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1797658181  nanos:642921460}}  usage:PhyIoUsageMgmtOnly  networkUUID:"154a6208-97ec-425d-863e-9f4a2dbc9de1"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1797658241  nanos:763054981}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"34dfa752-d392-41dc-9c48-a73e9bdebf8e"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1797658241  nanos:754835599}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"cc652b92-98a0-466c-87ce-9d1d4806c225"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.0.25:53: skipped nameserver 10.35.0.25: DNS server is from a different network"  timestamp:{seconds:1797658241  nanos:753792254}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"257e9898-9866-40ea-9876-f186fa024a4b"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797657780  nanos:577432921}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"eq\xee\xd7sb\xa2\xc5[\xfd'\xab]ُ\xb4\xcb\xe7\xe6\x91)\x9d\xdcO\xb8\x9e\xf8Z{\xcd&c"  sha_tls_root_ca:"eq\xee\xd7sb\xa2\xc5[\xfd'\xab]ُ\xb4\xcb\xe7\xe6\x91)\x9d\xdcO\xb8\x9e\xf8Z{\xcd&c"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1797657781  nanos:480554744}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

This is the only failure in the run so far — no shared root cause to check against. I have enough to write up the finding.

###### Root cause

`TestDNSFunctionality` expects eth0–eth2 to resolve DNS successfully and only eth3 to show a resolution error, but live inspection shows `eth2` has *never* succeeded a single connectivity check since boot (`LastSucceeded: 0001-01-01`), continuously failing every 60s test cycle (`timer.port.testinterval`) with `"interface eth2: no DNS server available"`, from `05:21:58` all the way through the test's timeout at `05:30:45` and still ongoing now. This happens even though the per-interface DHCP-provided DNS config is correct and has been on disk since `05:23:28` (`/run/dhcpcd/resolv.conf/eth2.dhcp` → `nameserver 10.35.3.25`), and `/etc/resolv.conf` includes it too — meaning `nim`'s connectivity tester is using a stale/empty DNS view for eth2 specifically. This traces to `pkg/pillar/netmonitor/linux.go`'s `GetInterfaceDNSInfo`, which caches per-ifIndex DNS info (`m.ifIndexToDNS`) on first lookup and only refreshes it via an `fsnotify` watch on dhcpcd's resolv.conf directory or on link add/delete events; for eth2 the cache appears to have been seeded empty before the resolv.conf file existed, and the subsequent write/create event never invalidated it, permanently wedging `GetDNSServers()`'s view of eth2 to empty while eth0/eth1 recovered normally. Meanwhile eth3's error ("skipped nameserver ... DNS server is from a different network") is the test's intentionally-expected condition, not a symptom of the same bug. This is the only failure in this run (nothing else to share a cause with), and I found no mention of this specific signature (`ifIndexToDNS`/per-interface DNS cache never refreshing) in `live-ledger.md` — the ledger's other `TestDNSFunctionality` entries are different mechanisms (a `WatchDeviceInfo` subscribe-after-send race, and separate `CREATING_VOLUME` containerd-unpack stalls) — so this looks like a new, previously-undocumented failure mode, likely a real product bug in nim's DNS-info caching rather than an environment/infra issue.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3fb6d4fe7570
to receive something.
```

##### Claude's conclusion

Host is healthy (4% CPU, no swap, only 2 client sessions), ruling out infra contention as a cause here. This confirms the failure is specific to EVE/test timing, not environment overload.

I have enough evidence to write the root cause.

**Root cause:** This is a repeat of the well-known "DPC cutover race / budget too tight" for `TestMgmtTrafficRoutedViaApp` at the "firewall restricted, check 1/2" checkpoint. Live evidence: phase 4 migrated the mgmt DPC to eth1 (static `10.60.20.5`/gw `10.60.20.150`, routing through `mgmt-gw-app`'s NAT) at `06:02:58`, and the test's "mgmt-via-app-active" checkpoint passed at `06:03:53` — but `adam-stdout` shows the controller traffic satisfying that checkpoint actually came from EVE's stale direct eth0 IP (`10.60.10.104`, last seen at `06:03:53`), not from the app's NATed WAN IP. When phase 5's firewall rules were applied at `06:03:53` (restricting the controller/DNS to only the app's WAN IP), that masking eth0 traffic was cut off, and the genuine app-route DPC never produced a successful metrics round-trip within the 180s budget — live `/persist/status/nim/DevicePortConfigList/global.json` on the still-paused device confirms the eth1 DPC has `LastSucceeded: 0001-01-01` (never) and is still failing now with `context deadline exceeded` via eth1, long after the test's `06:06:53` deadline. `evetest broker status` shows a healthy, uncontended host (4% CPU, no swap), ruling out infra contention. Per `live-ledger.md`, this exact "stale-fallback-masking-then-genuine-app-route-timeout" mechanism at this precise checkpoint is a known, long-recurring issue for this test, dating back to at least run #35 (2026-11-21), recurring repeatedly since (including multiple times already in this same ledger file, e.g. the entries referencing "doomed fallback attempt"/`routing_test.go:1453-1454`). This does not share a root cause with the earlier `TestDNSFunctionality` failure already investigated in this run (a per-interface DNS-cache-never-refreshing bug in `nim`'s `GetInterfaceDNSInfo`) — that's an unrelated mechanism.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.006s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 25f2463a-abc4-4ced-aba3-7b9166ac710c found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

These vtpm/evetpm commits (the branch tip at `702803088`, cherry-picked into `13.4-stable` on 2026-12-18) landed the day before this run and this test/failure has no prior entry in the ledger, so this is a new, first-seen failure.

###### Root cause

Live `evetest eve logs` show the real sequence: `domainmgr` tried to set up the vTPM for app `25f2463a-…` and got `failed to get SWTPM state encryption key: refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` — the exact guard added in commit `6fa27fa9d` (*vtpm: fail a launch when the PCR bank probe fails*). Because `domainmgr` treats a vTPM-setup failure as non-fatal, the app's domain still reached `RUNNING` with no SWTPM process ever started, which is what the test observes as `SWTPM_OWNER=none`.

The device's TPM genuinely has a SHA-256 bank and a sealed disk key — `vaultmgr` (in zedbox) probed at 05:18:12 and logged `SHA-256 PCR bank supported: true (TPM enabled: true)`. But the separate `vtpm` service process (its own container, PID 2913, started at 05:16:55 — well before the device cert was generated at 05:18:00–05:18:11) ran its own, independent probe at 05:19:08 and got `SHA-256 PCR bank supported: false (TPM enabled: false)`. `IsTpmEnabled()` (file-existence check on `/config/device.cert.pem`/`device.key.pem`) evidently read stale/inconsistent state in the vtpm container at that moment, so `pcrBankSHA256Probe` short-circuited to "no bank" *without even querying the TPM* (per the code, it only calls the TPM when `IsTpmEnabled()` is true) — and that negative, non-error answer is now cached for the life of the vtpm process (per the new serialized-cache logic in `cf0d045c1`/`702803088`). The new legacy-key refusal then correctly detected the inconsistency (bank=false but a sealed key exists) and refused — which is its intended fail-safe behavior — but the actual bug is the vtpm container's `IsTpmEnabled()` getting a wrong/stale answer on devices that boot a vTPM app fast after onboarding, permanently poisoning the per-process cache.

This is clearly tied to the vtpm/evetpm changes vendored into `13.4-stable` the day before (`cfc606693`, `6fa27fa9d`, `2375faaca`, `cf0d045c1`, `702803088`) — previously this same "TPM enabled: false" misread would have silently fallen into the old `FetchVaultKey` path instead of hard-failing, so the behavior change exposes a pre-existing timing/visibility issue in `IsTpmEnabled()` for the vtpm container rather than being a wholly new bug. No other suite/failure in this run or the ledger shares this root cause, and there is no prior occurrence of this failure recorded in the ledger — this is a new, first-seen failure.

## [2026-12-18 -- 0.0.0-13.4-stable-14189b3d (run #163)](https://github.com/lf-edge/eve/actions/runs/50228796929)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/163/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"IZ5CI6PE"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1797570463  nanos:344315685}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd7"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd4"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/"  total:3908}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd12"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd14"}  storageList:{device:"nbd9"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd8"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/ingested"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/hostfs"  total:267}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd13"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd6"}  bootTime:{seconds:1797570303}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-14189b3d-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"d817ac14-12eb-4eaa-9af5-4a26e6c764bb"  lastRebootReason:"NORMAL: First boot of device - at 2026-12-18T05:05:37.925304052Z"  lastRebootTime:{seconds:1797570337  nanos:925304052}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1797570414  nanos:454600000}  lastSucceeded:{seconds:1797570463  nanos:344432738}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1797570463  nanos:344315685}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"5807db5e-2f7f-4bfc-9eff-b4aa3a014324"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1797570409  nanos:522462612}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"?.!\xb9\xa3u\xed\xdb_ǬaN0\xe1\xe1B8`\xbf!\xb8\x1f\xec\x84\xf3?\xfc\xfb\xb9I\t"  sha_tls_root_ca:"?.!\xb9\xa3u\xed\xdb_ǬaN0\xe1\xe1B8`\xbf!\xb8\x1f\xec\x84\xf3?\xfc\xfb\xb9I\t"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

This matches exactly: the scan at 05:07:02.918-05:07:02.919 landed right at the dmesg rename boundary (`keth1 → eth1` rename completed at 05:07:02 per dmesg above), so it still hit the empty window and permanently cached a blank MAC.

###### Root cause

This is the same known race documented repeatedly in the ledger: live `dmesg` shows the kernel renamed `eth1 → keth1` at boot (05:05:38) for NIM's passthrough reconfiguration and only renamed it back `keth1 → eth1` at 05:07:02, and the device's `domainmgr` logs show `checkAndFillIoBundle(1 eth1 ethernet1)` ran at 05:07:02.918-05:07:02.919 — within a few milliseconds of the rename completing — and hit `Can't find ifname eth1`, logging an empty MAC. Since this lookup is one-shot and never retried, `ethernet1`'s `ioAddressList` is permanently blank, confirmed still blank in the live `evetest eve info` output right now, which is exactly why the test's "eth1 reported as unused assignable adapter with a MAC address" check times out after 300s. Per the ledger, this is a known/recurring issue that has appeared in essentially every nightly run since 2026-11-20 (run #30), including the immediately preceding run on 2026-12-13 (run #138) with byte-for-byte the same symptom and mechanism — not a new regression. No PR diff was supplied for this investigation, so there's nothing to assess for relatedness.

## [2026-12-17 -- 0.0.0-13.4-stable-14189b3d (run #158)](https://github.com/lf-edge/eve/actions/runs/49980049020)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/158/)

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x943b1d82b00>: 
    failed to execute script over SSH for app cf45caf0-8d23-470b-8dcf-a4b3899cb878: SSH command on 172.20.20.123:2222: context deadline exceeded (stderr: )
    {
        msg: "failed to execute script over SSH for app cf45caf0-8d23-470b-8dcf-a4b3899cb878: SSH command on 172.20.20.123:2222: context deadline exceeded (stderr: )",
        err: <*fmt.wrapError | 0x943b1d82ae0>{
            msg: "SSH command on 172.20.20.123:2222: context deadline exceeded",
            err: <context.deadlineExceededError>{},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

`TestIntermittentConnectivity`'s Phase 2 ran `ping -c 50 -w 75 http-server.test` inside the app over SSH with an outer `80*time.Second` context timeout (`failover_test.go:899-902`), while eth0 still had the test's 20% packet-loss `netem` qdisc applied (confirmed live: `tc qdisc show` on the device shows `netem ... limit 1000 loss 20%` on eth0, matching the test's Phase 2 setup). `gotest.json` shows the SSH connection was established at 05:43:26.518 and the failure fired at 05:44:46.479 — almost exactly 80.0s later — so the outer context deadline, not `ping`'s own `-w 75` budget, is what actually expired.

This is the same underlying timing-margin bug already recorded in the ledger for this test on 2026-11-25 (run #55): too little slack between `ping`'s 75s deadline and the SSH call's 80s outer timeout under lossy conditions (there DNS lookup for `http-server.test` likely ate into the margin too). The proximate error differs only because of `14189b3d1` ("evetest: bound SSH scripts by their timeout", the HEAD commit of this build, 0.0.0-13.4-stable-14189b3d), which changed `runScriptOverSSH` to close the whole TCP connection (via `context.AfterFunc`) and return `fmt.Errorf("SSH command on %s: %w", addr, ctx.Err())` when the context expires mid-`session.Run`, instead of the old code's session-only close that previously surfaced as a SIGPIPE/exit-141 error. So this run's "context deadline exceeded" message is the new, cleaner surfacing of the identical old race, not a new regression — it's a known, recurring test-design weakness (insufficient margin between the ping's internal deadline and the harness's outer SSH timeout under 20% loss), now just reported more accurately by the SSH-timeout-handling change.

No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNI

##### Failure

```
timed out after 5m0.001972477s (excluding download) waiting for app "1630edfa-5ebd-4c4c-a7ed-8fa0ea7ffe83" (container-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

###### Root cause

Live inspection shows `container-app` (`1630edfa-...`) actually finished volume creation and reached `INSTALLED`, but has been stuck there because its network instance `local-ni` (`fbf8fbb4-...`) has been in `ZNETINST_STATE_ERROR` with `no port is matching label 'ethernet0'` continuously since 05:22:57 — over 5 minutes, confirmed by querying `ni-info` live and getting the identical unresolved error state right now.

Device logs explain why this is permanent rather than the usual transient race: at boot, NIM correctly promoted the `zedagent` DPC (which maps logical label `ethernet0`→`eth0`) over the fallback `lastresort` DPC. But at 05:22:52.733 that `zedagent` DPC's own controller-reachability test failed (`DPC_FAIL_WITH_IPANDDNS`, "context deadline exceeded" pinging `adam.evetest`) even though it had valid IP/DNS, so NIM fell back to the `lastresort` DPC (bare `eth0`, no `ethernet0` label). `lastresort` then passed its own connectivity test at 05:23:36 and was promoted as the new, lasting current DPC — and NIM never re-tested the higher-priority `zedagent` DPC again afterward (no further `DPC verify` activity in the logs through now). Since `local-ni`'s port selection requires the label `ethernet0`, which only exists in the abandoned `zedagent` DPC, it has remained stuck in `ZNETINST_STATE_ERROR` for the rest of the test.

This is a variant of the broader "lastresort/zedagent DPC race" class that's well documented in the ledger (recurring since at least 2026-11-20, run #30, hitting `TestAccessVLANs`, `TestApplicationGateway`, `TestMgmtTrafficRoutedViaApp`, `TestVLANSubinterfaces`, etc. with the same `no port is matching label` signature) — but all prior ledger occurrences were the *forward* direction (lastresort→zedagent) self-healing within seconds. Here the direction is reversed: a working `zedagent` DPC was demoted back to `lastresort` after one failed controller ping, and never got retried, so it did not self-heal within the test's 5-minute budget. The ledger does record this DPC-demotion-and-no-automatic-retry mechanism once before (line 651, a different test, `DPC_FAIL_WITH_IPANDDNS` causing a fallback that only recovers after NIM's 60s idle-retry loop runs its course) — so this is a known subclass of the broader known race, not a brand-new mechanism, though its first occurrence specifically for `TestLocalNI`/`local-ni`. `evetest broker status` shows the host (`pve-kratos`) at only ~10% CPU and no swap use, so host oversubscription (the cause of most other recent `TestLocalNI` failures in the ledger) does not apply here — this is a distinct, networking/DPC-race root cause, not the usual CREATING_VOLUME contention issue.

## [2026-12-15 -- 0.0.0-13.4-stable-89d22b17 (run #148)](https://github.com/lf-edge/eve/actions/runs/49467433323)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/148/)

### TestDeviceConnectivitySuite: failure analysis

#### TestVLANSubinterfaces

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: vlan10 IP in 172.22.10.0/24, vlan20 IP in 172.22.20.0/24, eth0 IP in 192.168.77.0/24
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"P4SCRYJT" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" dns:{} ipv4_up:true networkErr:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1797314034 nanos:143444280} severity:SEVERITY_ERROR} localName:"eth0" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan10" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1797314034 nanos:154842120}} localName:"vlan10" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan20" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true networkErr:{timestamp:{seconds:1797314034 nanos:143197837}} localName:"vlan20" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageShared} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/hostfs" total:267} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd5"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/status"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd7"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd0"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/certs"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd8"} storageList:{device:"nbd15"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd12"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd6"} storageList:{device:"nbd10"} storageList:{device:"nbd13"} storageList:{device:"nbd3"} bootTime:{seconds:1797313864} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"dad80ea0-4cd9-4ccd-a7d6-4f7b81d07c8d" lastRebootReason:"NORMAL: First boot of device - at 2026-12-15T05:51:38.153999597Z" lastRebootTime:{seconds:1797313898 nanos:153999597} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1797313975 nanos:180365215} lastSucceeded:{seconds:1797314034 nanos:154915228} ports:{ifname:"eth0" name:"ethernet0" free:true dhcpType:4 subnet:"<nil>" proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1797314034 nanos:143444280} severity:SEVERITY_ERROR} usage:PhyIoUsageShared networkUUID:"c109749c-35f2-484c-b0f4-204887e63159" mtu:1500} ports:{ifname:"vlan10" name:"vlan10" isMgmt:true free:true dhcpType:4 subnet:"172.22.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797314034 nanos:154842120}} networkUUID:"c109749c-35f2-484c-b0f4-204887e63159" mtu:1500} ports:{ifname:"vlan20" name:"vlan20" free:true dhcpType:4 subnet:"172.22.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797314034 nanos:143197837}} networkUUID:"c109749c-35f2-484c-b0f4-204887e63159" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1797313970 nanos:125482296} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\xfa3\xc4\x15\x1b\xde\x17\xb7q'nܑ\x1e2\xfdH%\xba:\x1e;\xf6֑}d+\x15/g\xee" sha_tls_root_ca:"\xfa3\xc4\x15\x1b\xde\x17\xb7q'nܑ\x1e2\xfdH%\xba:\x1e;\xf6֑}d+\x15/g\xee"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

This confirms exactly the known pattern: eth0 has no IPv4 address at all, a stuck `dhcpcd: eth0 [ip4]` process, while vlan10/vlan20 have active dhcpcd processes that succeeded. The SDN's untagged-segment dnsmasq log (serving the `192.168.77.0/24` network) shows zero real DHCP transactions since it started at boot — only periodic "available DHCP range" housekeeping entries — confirming eth0's DHCPDISCOVER never reached the untagged dnsmasq.

Root cause: this is the long-standing, recurring `TestVLANSubinterfaces` issue first documented in the ledger on 2026-11-25 (run #55) and recurring on 2026-12-05 (run #106) and 2026-12-12 (run #132) — a race between the SDN network-model switch to the VLAN topology and the device's DHCP client re-acquisition on the untagged `eth0` port, where eth0's DHCPDISCOVER never reaches the untagged segment's dnsmasq while vlan10/vlan20 (mgmt-capable, non-racing ports) succeed normally. Today's live evidence reproduces the identical signature (stuck `dhcpcd: eth0 [ip4]`, no IPv4 on eth0, empty untagged dnsmasq transaction log), so this is the same known, still-unfixed recurring issue, not a new regression.

## [2026-12-14 -- 0.0.0-13.4-stable-89d22b17 (run #143)](https://github.com/lf-edge/eve/actions/runs/49216163781)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/143/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"BO714OTJ" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1797225320 nanos:573991747}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/clear"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd11"} storageList:{device:"nbd14"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/" total:3908} storageList:{device:"nbd10"} storageList:{device:"nbd0"} storageList:{device:"nbd4"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd13"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"vda" total:65536} storageList:{device:"nbd2"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/hostfs" total:267} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd7"} storageList:{device:"nbd9"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} bootTime:{seconds:1797225167} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"582d0912-0621-4efb-950e-371001a900c3" lastRebootReason:"NORMAL: First boot of device - at 2026-12-14T05:13:12.740862879Z" lastRebootTime:{seconds:1797225192 nanos:740862879} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1797225280 nanos:325018064} lastSucceeded:{seconds:1797225320 nanos:574047305} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797225320 nanos:573991747}} usage:PhyIoUsageMgmtAndApps networkUUID:"cf3f8266-5180-4c92-b8a7-cd37915be0e4" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1797225263 nanos:940157583} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"uC\xb9\xb6m a\xb1Yk\x14\xee\xd2\xca\x0eK\x80\xcb(\x9bF\x98g\xa6\xe1\x03O{\xc4\x15\xfe\"" sha_tls_root_ca:"uC\xb9\xb6m a\xb1Yk\x14\xee\xd2\xca\x0eK\x80\xcb(\x9bF\x98g\xa6\xe1\x03O{\xc4\x15\xfe\""} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

The live evidence confirms this is the exact same known race documented repeatedly in the ledger.

**Root cause:** `checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:14:41.132Z (boot+114.13s, boot time 1797225167) and immediately hit `getMacAddr: Can't find ifname eth1` (`domainmgr.go:3481`), so `checkAndFillIoBundle(1 eth1 ethernet1) found macaddr ` came back empty — leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since this is a one-shot lookup that's never retried. Live `dmesg` confirms why: the kernel renamed `eth1 → keth1` at boot+27.5s (NIM reconfiguring it for passthrough) and only renamed it back `keth1 → eth1` at boot+114.1s — domainmgr's scan at +114.13s landed right at the trailing edge of that ~87s rename window, just as `eth1` was flickering back into existence. This is the identical, already-diagnosed `domainmgr`/kernel-interface-rename race for `TestNetworkAdapterPassthrough` documented in the ledger, which has recurred in essentially every nightly run since 2026-11-20 (run #30), including the immediately preceding night (2026-12-13, run #138) with byte-for-byte the same symptom. It's the only failure in this run, so there's nothing else to correlate it with, and no PR diff was supplied — this is a long-standing, known/unfixed product race, not a new regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x2bb585ec30c0>: 
    failed to execute script over SSH for app e3f744cb-dd25-482d-b91c-26d8aa2d54d3: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution
    )
    {
        msg: "failed to execute script over SSH for app e3f744cb-dd25-482d-b91c-26d8aa2d54d3: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution\n)",
        err: <*ssh.ExitError | 0x2bb58698fe00>{
            Waitmsg: {status: 2, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

That's fine, no cleanup needed (no file was actually written). I have what I need for the root cause analysis.

**Root cause**: `TestIntermittentConnectivity` intentionally applies 20% packet loss (`tc qdisc ... netem loss 20%`) on the EVE device's uplink `eth0` (confirmed live via `evetest sdn net-model`/`tc qdisc show`), then has the test app `ping http-server.test` through that lossy link. The app's DNS resolution goes through EVE's `dnsmasq` (zedrouter, confirmed live via `/run/zedrouter/dnsmasq.bn1.servers` → `server=10.16.16.25@eth0`), which forwards queries to `10.16.16.25` over the same lossy `eth0`. In this run the DNS query (or its reply) was simply dropped by the 20% loss, so `ping` failed immediately with `Temporary failure in name resolution` (exit 2) rather than via any timeout — this happened ~18s after the ping was started (05:31:56→05:32:14), well within the test's budgets, so it's a straight DNS-lookup failure, not a slow/timeout race.

This does **not** match the earlier recorded flake for this same test (SSH-context-timeout → SIGPIPE/exit 141, from a prior nightly run), and a search of `live-ledger.md` finds no prior occurrence of this "Temporary failure in name resolution" / exit-status-2 signature — so this is a new/first-seen flake, though it's the same underlying test-design weakness (DNS lookup for `http-server.test` isn't shielded from the injected packet loss) manifesting via a different proximate mechanism. No evidence of broker/host overcommit or other infra issue was found to be involved.

## [2026-12-13 -- 0.0.0-13.4-stable-89d22b17 (run #138)](https://github.com/lf-edge/eve/actions/runs/49069379149)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/138/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"YNLIGODH" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1797138649 nanos:654240657}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/hostfs" total:267} storageList:{device:"nbd1"} storageList:{device:"nbd11"} storageList:{device:"nbd12"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd9"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd13"} storageList:{mountPath:"/" total:3908} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/clear"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd0"} storageList:{device:"nbd14"} storageList:{device:"nbd10"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd5"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/clear/volumes"} bootTime:{seconds:1797138482} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"d946408f-d3b2-47ee-aad9-a2baca81190e" lastRebootReason:"NORMAL: First boot of device - at 2026-12-13T05:08:37.730135784Z" lastRebootTime:{seconds:1797138517 nanos:730135784} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1797138608 nanos:52920168} lastSucceeded:{seconds:1797138649 nanos:654361020} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797138649 nanos:654240657}} usage:PhyIoUsageMgmtAndApps networkUUID:"8bb15cb8-990a-47ae-993d-57f73683c13d" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1797138590 nanos:249464400} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"5o'O\x0fqi\xf2\xc7d2G\xdf\x11\xb0\x9f\x08r\xde:PD\x07\\\xe6\xf5@s\x9c\xe1\xb8=" sha_tls_root_ca:"5o'O\x0fqi\xf2\xc7d2G\xdf\x11\xb0\x9f\x08r\xde:PD\x07\\\xe6\xf5@s\x9c\xe1\xb8="} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

This confirms the exact known race. The boot time was 05:08:02 (bootTime:1797138482 → boot+~27.6s = 05:08:29 roughly, aligns with dmesg timestamps). The `checkAndFillIoBundle` scan at 05:10:09.786 hit `Can't find ifname eth1` right in the rename window (eth1→keth1 at boot+36s, keth1→eth1 at boot+127.7s), leaving ethernet1's MAC permanently blank since it's a one-shot, non-retried lookup.

**Root cause:** Confirmed live — `domainmgr`'s one-shot `checkAndFillIoBundle(1 eth1 ethernet1)` scan hit `Can't find ifname eth1` at 05:10:09.786 and left `ethernet1`'s MAC address blank permanently (it never retries). Live `dmesg` confirms the kernel renamed `eth1 → keth1` at boot+36.1s for passthrough setup and only renamed it back at boot+127.8s — the domainmgr scan landed inside that ~92s rename window. This is the identical `domainmgr`/kernel-interface-rename race documented extensively in `live-ledger.md`: it has recurred in essentially every nightly run since 2026-11-20 (run #30), including the two immediately preceding nights (2026-12-11/12), with byte-for-byte the same symptom and mechanism. It's the only failure in this run, so there's nothing else to correlate it with, and no PR diff was given.

This is a long-standing, known, unfixed product race — not a new regression.

## [2026-12-12 -- 0.0.0-13.4-stable-89d22b17 (run #132)](https://github.com/lf-edge/eve/actions/runs/48933772351)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/132/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 180.001s.
The function passed to Eventually failed at /evetest/tests/networking/dns_test.go:471 with:
Unexpected error:
    <*errors.errorString | 0x201bb9ea0fa0>: 
    no SSH endpoints found for app "423ec612-bf42-4a65-92d9-b5daebf90062" on device "edge-dev"
    {
        s: "no SSH endpoints found for app \"423ec612-bf42-4a65-92d9-b5daebf90062\" on device \"edge-dev\"",
    }
occurred
```

##### Claude's conclusion

###### Root cause

The SSH check in `TestDNSFunctionality` fails because `RunShellScriptInsideApp` computes the app's SSH endpoint from `d.GetDeviceIPAddress("ethernet1")` (`evetest/edgedevice.go:2112-2114`), which reads the device's *currently selected* `DevicePortConfigList` entry (`GetDeviceIPAddress`, `edgedevice.go:367-394`). Live on `edge-dev`, `/persist/status/nim/DevicePortConfigList/global.json` shows `"CurrentIndex":-1` — no DPC is currently selected at all — even though all four ports (`eth0`-`eth3`) are actually up with valid IPs and the `dns-test-app` itself reached `RUNNING` with IP `10.11.12.2` on `ethernet1` just fine. Since `CurrentIndex` is invalid, `GetDeviceIPAddress` returns no IPs, so no SSH endpoint can ever be constructed — hence `no SSH endpoints found`.

The device logs explain exactly how it got stuck: Phase 4 of the test re-applies `devConfig` (the original, unmodified 4-port system-adapter config) right after Phase 3's `brokenDNSConfig`/fallback exercise. `nim` treats this re-application as a "new DPC" (new `TimePriority`, logged at 05:19:07), but the merged/compressed entry inherits **stale** `TestResults` from Phase 1's early-boot transient failure (`LastFailed: 05:18:55`, with errors like `link not up for interface eth0/eth1/eth2`, `eth3 DNS misbehaving` — leftover text from before the links came up, not current reality). `dpcmanager.getNextTestableDPCIndex` (`pkg/pillar/dpcmanager/verify.go:474-505`) then refuses to retest that DPC because `LastFailed` is "recent," and the real cooldown (`DpcMinTimeSinceFailure`, default **5 minutes**, `dpcmanager.go:230`) is well longer than the test's 3-minute SSH-wait budget. The logs confirm `nim` gave up after two failed lookup attempts (05:19:07 and 05:19:55, both "nothing testable") and never retried again for the rest of the test — `CurrentIndex` stayed at -1 all the way to the 180s timeout and remains so now, live.

This looks like a real product bug: re-applying an already-active, identical DPC shouldn't reset it into a stale failure/cooldown state when the config content hasn't changed and the ports are demonstrably healthy. I checked `live-ledger.md` for `"no SSH endpoints"` and for this mechanism — there are no prior matches; this run's ledger has two other `TestDNSFunctionality` failures (a `WatchDeviceInfo` subscribe-after-send race, and an unrelated `CREATING_VOLUME` stall under host oversubscription), both different mechanisms from this one. This is a new, third failure mode for this test, not previously recorded as known/recurring.
#### TestVLANSubinterfaces

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: vlan10 IP in 172.22.10.0/24, vlan20 IP in 172.22.20.0/24, eth0 IP in 192.168.77.0/24
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"KR0BSZXF" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" dns:{} ipv4_up:true networkErr:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1797055176 nanos:536361869} severity:SEVERITY_ERROR} localName:"eth0" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan10" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1797055176 nanos:549612636}} localName:"vlan10" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan20" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true networkErr:{timestamp:{seconds:1797055176 nanos:549633833}} localName:"vlan20" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageShared} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd6"} storageList:{device:"nbd10"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd5"} storageList:{device:"nbd1"} storageList:{device:"nbd11"} storageList:{device:"nbd4"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd0"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/hostfs" total:267} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd3"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd8"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd13"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd2"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/certs"} bootTime:{seconds:1797055012} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"f80fd8e7-1848-41b4-8fd3-ef1b53671c84" lastRebootReason:"NORMAL: First boot of device - at 2026-12-12T05:57:24.758291415Z" lastRebootTime:{seconds:1797055044 nanos:758291415} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1797055123 nanos:251127868} lastSucceeded:{seconds:1797055176 nanos:549728710} ports:{ifname:"eth0" name:"ethernet0" free:true dhcpType:4 subnet:"<nil>" proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1797055176 nanos:536361869} severity:SEVERITY_ERROR} usage:PhyIoUsageShared networkUUID:"90d52642-d3db-464a-bae7-3a4a8b38cdc1" mtu:1500} ports:{ifname:"vlan10" name:"vlan10" isMgmt:true free:true dhcpType:4 subnet:"172.22.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797055176 nanos:549612636}} networkUUID:"90d52642-d3db-464a-bae7-3a4a8b38cdc1" mtu:1500} ports:{ifname:"vlan20" name:"vlan20" free:true dhcpType:4 subnet:"172.22.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1797055176 nanos:549633833}} networkUUID:"90d52642-d3db-464a-bae7-3a4a8b38cdc1" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1797055118 nanos:276201647} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x12\x02\xe49\xda\x07\t.\xcf\x1f\x04\x0b\x169\x19fEN\xda\xda\x075!\xcbŞЁ\xe9W=\n" sha_tls_root_ca:"\x12\x02\xe49\xda\x07\t.\xcf\x1f\x04\x0b\x169\x19fEN\xda\xda\x075!\xcbŞЁ\xe9W=\n"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

**Root cause:** This is a known, recurring issue — live evidence reproduces the exact same mechanism documented in `live-ledger.md` for `TestVLANSubinterfaces` on 2026-11-25 (run #55) and 2026-12-05 (run #106): eth0 (expected to land on the untagged `192.168.77.0/24` segment) never acquires a DHCP lease and is left with no IPv4 address at all (`ip -4 addr show` confirms no address on eth0), while vlan10 and vlan20 correctly obtained their leases (172.22.10.15/172.22.20.15) and a `dhcpcd: eth0 [ip4]` process is still alive and stuck. On the SDN side, `/run/dnsmasq/dhcpsrv-network-untagged.log` on the untagged segment shows zero actual DHCP transactions since boot — only periodic "available DHCP range" housekeeping lines — confirming eth0's DHCPDISCOVER never reached the untagged dnsmasq, the same race between the SDN network-model switch and the device's DHCP re-acquisition on the untagged port noted previously. This does not appear to share a root cause with the earlier `TestDNSFunctionality` failure in this run (an unrelated DPC-cooldown/stale-TestResults issue). This is a recurring known issue, first seen 2026-11-25 and recurring at least 2026-12-05 and now again today (2026-12-12), still unfixed.

## [2026-12-11 -- 0.0.0-13.4-stable-89d22b17 (run #126)](https://github.com/lf-edge/eve/actions/runs/48717368732)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/126/)

### TestAppNICsSuite: failure analysis

#### TestAppNICsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

This confirms: no EVE device was ever onboarded — the test harness died during its very first step (connecting to the broker to request device VMs), 20 seconds after Adam/image-server startup. There's nothing device-side to inspect because no device exists.

###### Root cause

The failure occurred at harness initialization, before any EVE device existed: `harness.go:919` (`evetest.Init`) tried to dial the broker at `10.208.13.88:50221` to request VM resources and got `dial tcp 10.208.13.88:50221: i/o timeout` ~20s after Adam/image-server startup (05:17:07 → 05:17:27). This is not a test-logic or device bug — `evetest eve info` confirms **no EVE device was ever onboarded**, since the harness never got past the broker handshake. Live evidence corroborates this is an ongoing infrastructure problem, not a one-off blip: running `evetest status` and `evetest broker status` *right now*, well after the failure, both hit the **exact same** `10.208.13.88:50221 i/o timeout` error — i.e. the broker is currently unreachable from this host, not just at the moment of the original dial.

This does not share a root cause with prior nightly failures in this run (I don't have other failures from this run to compare), and checking `live-ledger.md` for this exact error (`50221`, `dial tcp`, `connect to the broker`, `i/o timeout`) across all recorded nightly runs back to 2026-11-20 returns zero matches — this specific broker-connectivity failure has not been seen before and is new as of this run (2026-12-11).

Given no PR diff was provided for this failure, I'm omitting the RELATED line.

### TestAppRoutingSuite: failure analysis

#### TestAppRoutingSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This is a broker-connectivity failure, not an EVE/device or SDN bug — and no device was ever created. The gotest.json shows the harness started (gRPC server, Adam, image server all came up fine at 05:17:44) but then spent exactly 20s failing to dial the evetest-broker at `10.208.13.88:50221`, timing out at 05:18:04 with `i/o timeout` before any EVE device existed (`evetest status` now reports "No EVE devices found").

Live confirmation: running `evetest broker status` right now (independent of the paused test) produces the **identical** error — `dial tcp 10.208.13.88:50221: i/o timeout` — meaning the broker at that address is still unreachable from this runner at the time of investigation, not just a one-off blip during startup. This points to a network partition, firewall issue, or the broker process/host itself being down, rather than anything EVE-specific.

This is **not** the same root cause as the CREATING_VOLUME/host-oversubscription class that dominates this run's ledger (those all involve a live device stuck mid-unpack; here no device ever came up). I checked `live-ledger.md` for any prior occurrence of "failed to connect to the broker" / this exact dial-timeout signature and found none — this appears to be the **first recorded occurrence** of this failure mode in the ledger, so it should be treated as new rather than a known recurring issue.

No PR diff was provided for this investigation, so no RELATED verdict applies.

### TestAppsSuite: failure analysis

#### TestAppsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened at harness `Init` (05:17:21–05:17:42), ~20 seconds into the run, before the test ever requested or created an SDN or EVE device — `evetest status` now shows "No EVE devices found," and both `evetest sdn status` and `evetest eve info` confirm neither was ever initialized (SDN client not initialized / no devices onboarded). So there's no EVE/SDN state here to investigate; the failure is purely in reaching the evetest broker (the host that provisions device VMs) at `10.208.13.88:50221`.

Live confirmation: `evetest broker status`, run right now, still fails with the exact same error (`dial tcp 10.208.13.88:50221: i/o timeout`) — the broker is currently unreachable from this runner, not just at the moment of the original failure. That points to a network-level problem between this runner and the broker host (or the broker process/host being down), rather than anything in EVE's pillar/test code.

This is a new failure signature — I searched `live-ledger.md` for prior `TestAppsSuite` entries and for any mention of "broker", "10.208.13.88", or this "i/o timeout" pattern, and found no matches, so this is not a previously known/recurring issue in this ledger. It also doesn't share a root cause with any earlier failure in this run, since this is the only test that ran.

### TestControllerFaultsSuite: failure analysis

#### TestControllerFaultsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Based on this investigation, here's my analysis:

**Root cause:** This failure occurred during harness setup, before any EVE device was even created — `evetest status` shows "No EVE devices found," and the gotest.json timeline shows the suite failing just 20 seconds after `TestControllerFaultsSuite` started (05:17:09 → 05:17:29), right when the harness tried to request a device VM from the broker. The error — `dial tcp 10.208.13.88:50221: i/o timeout` — is a pure network connectivity failure to the broker host, not an EVE/product/test issue. I confirmed live that the broker is still unreachable right now (repeated `evetest status`/`evetest broker status` calls both return the identical dial timeout), while `evetest instances` (which only talks to the local harness process on port 50021) succeeds fine — so the local harness is healthy, but the remote broker at 10.208.13.88:50221 is not responding at all. I was not able to run deeper network diagnostics (`ping`, `ip route`) due to sandbox restrictions on this session, so I can't pin down whether it's the broker host itself being down, a network partition, or a firewall/routing change.

I searched `live-ledger.md` for this broker address, port, or the "failed to connect to the broker"/"i/o timeout" signature and found zero prior matches — this is not a known/recurring issue; it's new to this run. It also doesn't share a root cause with any other failure logged in this run (no other failures are present in this run's gotest.json besides this one). This looks like broker/infrastructure-host unavailability rather than an EVE bug.

### TestDeviceConnectivitySuite: failure analysis

#### TestDeviceConnectivitySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Confirmed: no EVE device was ever onboarded — the suite failed entirely during `Init`, before any device/SDN was created, because it couldn't reach the evetest broker.

**Root cause:** This suite failed immediately (within ~20s of starting, at `harness.go:919` in `evetest.Init`) trying to connect to the broker at `10.208.13.88:50221` — a TCP dial that timed out (`dial tcp 10.208.13.88:50221: i/o timeout`) rather than connection-refused, meaning packets to that broker host are being silently dropped (firewall/network-path issue) rather than reaching a stopped service. This is purely an infrastructure problem: no EVE device or SDN was ever provisioned (confirmed live — `evetest eve ssh` reports "no EVE devices are currently onboarded"), so there's nothing on the device/product side to investigate. Live reproduction confirms the broker is still unreachable right now: both `evetest status` and `evetest broker status` fail with the exact same `10.208.13.88:50221 ... i/o timeout` error, ruling out a transient blip at test start. I searched `live-ledger.md` for this exact signature (`failed to connect to the broker`, `50221`, `i/o timeout`, `Unavailable`) and found no prior occurrences — this is a new failure mode, not a previously recorded/recurring issue, and it's a different failure class entirely from the `CREATING_VOLUME`/host-oversubscription issues that dominate the rest of the ledger. Since this is a broker/network reachability problem rather than an EVE device or test-code issue, it's likely a transient network or broker-host outage affecting this specific run rather than a product regression.

### TestHardwareSuite: failure analysis

#### TestHardwareSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This is not an EVE/product failure — it failed before any device was ever provisioned. `TestHardwareSuite` is a hardware (physical-device) suite: at harness init time it must connect to the evetest-broker that owns physical hardware at `10.208.13.88:50221`. The gRPC dial timed out (`i/o timeout`) at 05:18:06, the test paused immediately in `Init()` (harness.go:919) before Adam ever saw a device registration (`adam-stdout` shows only startup, zero device connections; `evetest status` reports "No EVE devices found").

Live investigation confirms this is still true right now, minutes later: `evetest status` and `evetest broker status` both fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` error — so the broker host/service is still unreachable, not a one-off blip. Since no device was ever allocated there's nothing to SSH into or collect-info from; the only evidence is the connection failure itself.

This broker IP (`10.208.13.88`, the physical-hardware broker) and this failure mode don't appear anywhere in `live-ledger.md` — I found no prior hardware-broker connectivity failures in the history, only unrelated VM-broker (`farfalle`) oversubscription issues for software suites. So this is a new/first-seen issue, not a known recurring one, and it shares no root cause with anything else in this run (no other test ran in this suite before the failure).

Likely cause: the hardware-broker host/service at `10.208.13.88:50221` is down, not listening, or network-unreachable from this runner — an infrastructure issue outside EVE itself.

### TestLPSSuite: failure analysis

#### TestLPSSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No hits specifically for IP 10.208.13.88 or a broker-dial-timeout-at-Init failure — those matches are coincidental substring hits inside unrelated paragraphs. This failure mode (never reaching the broker at all) is new to this run and not in the ledger.

###### Root cause

This failure happened during `evetest.Init()`, before any EVE device or SDN was ever created — the test harness started its local gRPC/Adam/image servers fine (05:16:54) but then spent the full 20s dial timeout failing to reach the broker (the service that provisions the actual device VMs) at `10.208.13.88:50221`, erroring with `i/o timeout` at 05:17:14. Consistent with that, `evetest eve collect-info`/`ssh` have nothing to work with ("No EVE devices found"), and critically, `evetest status` and `evetest broker status` run live, right now, against this same broker address still fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout` — so the broker is still unreachable from this host at investigation time, not a one-off blip that already cleared.

This is a distinct failure signature from the dominant class in `live-ledger.md` (container-unpack stalls hitting the fixed `CREATING_VOLUME` timeout under host CPU/memory oversubscription, which has recurred since at least 2026-11-20) — that class requires a running device to even get into `CREATING_VOLUME`, whereas here no device was ever provisioned. I found no prior ledger entry mentioning this broker address or a broker-connect-timeout at `Init`, so this does not appear to be a known/recurring issue — it looks like a new network-connectivity problem between the test runner and the broker host (`10.208.13.88`), e.g. the broker process/VM being down, a network partition, or a firewall/routing change, rather than an EVE or test-code issue. I wasn't able to run direct network diagnostics (ping/nc/`ip route`/`/dev/tcp`) since those require approval unavailable in this run, so I can't pin down whether it's the broker process itself being down versus a network path issue — but the fact that it's still failing live rules out pure transient flakiness.

### TestPcibackErrorSuite: failure analysis

#### TestPcibackErrorSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

I have enough evidence to conclude. Here's the analysis:

**Root cause:** This failure occurred during harness `Init()`, before any EVE device, SDN, or VM was created — Adam, the image server, and the gRPC harness server all started normally locally, but the very first call out to the external evetest-broker at `10.208.13.88:50221` hung and hit a 20s dial timeout (`dial tcp 10.208.13.88:50221: i/o timeout`). Live confirmation: `evetest status` now shows "No EVE devices found" (nothing was ever provisioned), and `evetest broker status` independently fails with the exact same `i/o timeout` against `10.208.13.88:50221` when I run it live — so the broker is still unreachable from this runner right now, not just at test start. This points to an infrastructure/network problem (broker host down, broker process hung/crashed, or a network path issue between this runner and the broker) rather than anything in EVE or the test itself.

This does **not** share a root cause with the other failures recorded earlier in this run's ledger (those were `CREATING_VOLUME`/containerd-unpack-stall issues on an already-running device, and the previously-diagnosed `TestReportWarningsOnly` domainmgr ifname-matching bug) — this one never got far enough to reach that stage. Checking `live-ledger.md`, there is no prior entry for a broker-connection/dial-timeout failure like this — this is a **new** failure mode, not previously recorded as a known/recurring issue. No PR diff was supplied for this investigation.

### TestStorageSuite: failure analysis

#### TestStorageSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

This is confirmed: the broker at `10.208.13.88:50221` is unreachable both at test-start time (20s dial timeout at 05:17:47–05:18:07) and right now live, over a minute later — `evetest broker status` fails with the identical `dial tcp 10.208.13.88:50221: i/o timeout` error. No EVE device was ever created (`evetest status` reports "No EVE devices found"), confirming the test never got past harness initialization — it's purely an inability to reach the evetest-broker host/process, not an EVE or test-code issue.

I checked `live-ledger.md` for this exact error string (`failed to connect to the broker`) and found no prior occurrences across all logged nightly runs back to 2026-11-20, so this is not a previously known/recurring issue — it's new as of this run (2026-12-11).

Root cause: the broker host at 10.208.13.88 was/is unreachable on port 50221 (connection timeout, not refused — consistent with the host being down, unreachable on the network, or the broker process not listening), preventing the harness from even provisioning an EVE device for this suite. This looks like an infrastructure/environment problem with the broker rather than anything in the EVE codebase or test logic.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetworkInstanceSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Nothing further relevant there. The picture is clear enough now.

###### Root cause

This failure happened before any EVE device or SDN was even created — `evetest status` reports "No EVE devices found," and the harness logs show only local Adam/image-server startup in the 20 seconds before the failure, with no device-side activity at all. The actual failure is `harness.go:919: Init()` failing to dial the evetest-broker itself at `10.208.13.88:50221`, getting a TCP `i/o timeout` after a ~20s dial window (05:17:45 → 05:18:05).

I confirmed this live: both `evetest broker status` and `evetest status` right now return the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, meaning the broker is still unreachable minutes later, not just a transient blip during test startup. This points to a network/infrastructure problem reaching the broker host (`10.208.13.88`) — e.g. broker process down, broker host unreachable, or a network partition between this runner and the broker — rather than anything in EVE, the SDN, or the test logic.

I searched `live-ledger.md` for this signature (`broker at`, `dial tcp`, `i/o timeout`, `failed to connect to the broker`) and found no prior occurrences — this is a new/first-seen failure mode, not a known recurring issue, and it does not share a root cause with any of the `CREATING_VOLUME`/containerd-unpack-stall or `RESOLVING_TAG` issues documented repeatedly in the ledger, since no device was ever created in this run.

### TestTelemetrySuite: failure analysis

#### TestTelemetrySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No prior occurrences of this exact signature anywhere in the ledger. This is a new failure type.

###### Root cause

The test failed before any EVE device/VM was even created — it died inside harness `Init()` (harness.go:919) trying to establish the initial gRPC connection to the **evetest-broker** itself at `10.208.13.88:50221`, timing out after 20s. This is not an EVE product or test-logic bug; the broker host was simply unreachable at that moment.

Live evidence confirms this is still ongoing, not a one-off blip: I re-ran `evetest broker status` myself just now and got the identical `dial tcp 10.208.13.88:50221: i/o timeout` after another 20s hang, and `evetest eve ssh` / `evetest logs` both report `no EVE devices are currently onboarded` — consistent with no device ever having been allocated because the broker call never succeeded. `evetest instances` does show this harness's own local gRPC server (port 50021, unrelated to the broker) still running and paused.

This does not match any entry in `live-ledger.md` — there is no prior "failed to connect to the broker" / broker-dial-timeout signature recorded, so this is a new occurrence, not a known/recurring issue, and it is not the same root cause as the `CREATING_VOLUME`/`RESOLVING_TAG` classes that dominate the ledger. Since the broker connection itself is still down live and this happened at harness init (before any device existed), this looks like an infrastructure/network problem on the broker host or path to it (broker process down, overloaded, or network partition) rather than anything in EVE or this test. No PR diff was provided for this investigation, so no RELATED verdict applies.

## [2026-12-08 -- 0.0.0-13.4-stable-89d22b17 (run #121)](https://github.com/lf-edge/eve/actions/runs/47990785072)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/121/)

### TestControllerFaultsSuite: failure analysis

#### TestInfoDroppedOnRejectionKeepsDeviceReporting

##### Failure

```
timed out after 5m0.010977482s (excluding download) waiting for app "610414fd-04f9-4478-8b7b-1f66e58c6027" (reported-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

This is the same containerd-unpack stall that has hit `CREATING_VOLUME`-class tests throughout this run and past nightlies. Device logs show `CreateVolume(4616b4ae-1154-43da-9594-ab6a0d1db88c#0)` fire at 05:25:30.610 and `zedbox` log `UnpackClientImage: for image ...lfedge/evetest-ubuntu-ctr@sha256:333e5c...` immediately after at 05:25:30.612 — and then nothing further for that volume ever again; `zedagent` logs "`FileLocation is empty`" continuously from 05:26:17 through the live check at 05:30:31 (4+ minutes), and live inspection confirms zero containerd snapshots, images, or tasks exist in the `eve-user` namespace, so the unpack never even produced partial state. Live `/proc/pressure/io` on the device shows severe I/O pressure (avg10 ≈ 90%, both `some` and `full`), while CPU pressure is near zero and load average (3.5) is well above the single CPU the VM actually sees (`nproc` reports 1 despite `evetest status` listing 4 configured) — consistent with a starved/overcommitted VM stalling on I/O during image extraction rather than a device or product bug.

This is a known, long-recurring issue: the exact same test (`TestInfoDroppedOnRejectionKeepsDeviceReporting`), same app name (`reported-app`), and identical `CREATING_VOLUME` timeout signature is already documented in the ledger going back to run #30 on 2026-11-20, and the broader `CREATING_VOLUME`/stalled-unpack class has recurred in nearly every nightly run since (173+ matching lines through 2026-12-05, plus more `CREATING_VOLUME` failures already logged elsewhere in this same run). No PR diff was provided for this investigation, so no RELATED verdict applies.

## [2026-12-07 -- 0.0.0-13.4-stable-89d22b17 (run #116)](https://github.com/lf-edge/eve/actions/runs/47753089067)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/116/)

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000035762s (excluding download) waiting for app "c70ef232-ea4b-4b2d-8f4c-d95bb25793d1" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (2% CPU, low swap, not oversubscribed), confirming this is not a resource-contention issue like the CREATING_VOLUME class.

###### Root cause

This is a hung OCI tag-resolve call, not a dead device/registry/host. Device logs show `downloader` created the resolve config for `lfedge/evetest-ubuntu-ctr:1.0` at 05:21:44.039 and `zedbox` logged `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0) getting image ref` at 05:21:44.040 — and then never logged again for that request through the 5-minute timeout and up to my live check (~05:27, over 5 minutes later), leaving the app stuck in `RESOLVING_TAG`. Live checks show the device itself is healthy and idle (load 0.07-0.11, `uptime`/`nproc` show no pressure), and a manual `curl` from the device to the exact same registry/manifest endpoint (`192.168.170.2:5000`) returns `200` in 0.27s — so the registry was reachable and fast, but the specific resolve goroutine simply stalled and never returned, retried, or logged again. `evetest broker status` also shows a healthy, non-oversubscribed host (2% CPU, no swap pressure), ruling out environment contention as the cause here.

This is a known, recurring issue per `live-ledger.md`: this exact `RESOLVING_TAG` hang against the same registry `192.168.170.2:5000` for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family has been documented twice already in this run's ledger (both attributed to the same mechanism — `downloader`'s stall-detector, `maxStalledTime` default 600s, can never fire before the test's fixed 5-minute timeout), tracing back to 2026-11-20 (run #30). This is at least the fourth recorded occurrence of this specific `RESOLVING_TAG` signature, distinct from the much more common `CREATING_VOLUME`-under-host-oversubscription failure class that otherwise dominates this suite's failures.

## [2026-12-06 -- 0.0.0-13.4-stable-89d22b17 (run #111)](https://github.com/lf-edge/eve/actions/runs/47610881183)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/111/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"VDVHK9WZ" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796533749 nanos:808012170}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/hostfs" total:267} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/certs"} storageList:{device:"vda" total:65536} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/status"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd10"} storageList:{device:"nbd11"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd1"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd8"} storageList:{device:"nbd12"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd5"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd4"} storageList:{device:"nbd0"} storageList:{device:"nbd7"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd15"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd14"} bootTime:{seconds:1796533594} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"8b6ffde0-844d-4b26-8f35-3f95c6fe9a15" lastRebootReason:"NORMAL: First boot of device - at 2026-12-06T05:07:00.323488138Z" lastRebootTime:{seconds:1796533620 nanos:323488138} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796533707 nanos:448730211} lastSucceeded:{seconds:1796533749 nanos:808064062} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796533749 nanos:808012170}} usage:PhyIoUsageMgmtAndApps networkUUID:"237cb140-9720-4ebf-b007-a02c6634a5c1" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796533691 nanos:920382988} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"K\x81\x06aX -Ә\x8c\xee\xf5x\x8c\x8d\xbb\xe8c\x1e\xed\xfb3\xaacꃪ\xfe\x08ZFR" sha_tls_root_ca:"K\x81\x06aX -Ә\x8c\xee\xf5x\x8c\x8d\xbb\xe8c\x1e\xed\xfb3\xaacꃪ\xfe\x08ZFR"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same known kernel-interface-rename race documented in the ledger. `dmesg` on the device shows the kernel renamed `eth1 → keth1` at boot+27.9s (NIM reconfiguring it for passthrough) and only renamed it back `keth1 → eth1` at boot+115.3s. Device logs show `domainmgr`'s one-shot `checkAndFillIoBundle(1 eth1 ethernet1)` ran at 05:08:29.516 (boot+~29.5s) — squarely inside that ~87s rename window — and found an empty MAC address (`found macaddr ` with nothing after it), compared to the successful `eth0`/`ethernet0` lookup a moment earlier that did resolve a MAC. Since this lookup is never retried, `ethernet1`'s MAC/`ioAddressList` stays permanently blank, which is exactly what the test's 300s timeout is waiting to see populated.

Per the ledger, this exact failure (`TestNetworkAdapterPassthrough` / `domainmgr` rename race) has recurred in essentially every nightly run since 2026-11-20 (run #30), including the two immediately preceding nights (2026-12-03 run #96, 2026-12-04 run #101) with byte-for-byte the same symptom. This is a long-standing, known/unfixed product race, not a new regression; it is the only failure in this run so there's nothing else to correlate it with, and no PR diff was supplied for this investigation.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```
timed out after 5m0.000207079s (excluding download) waiting for app "0cf951ae-f4b7-4908-8ed5-74ad10b6c23e" (dns-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This is a known, long-recurring issue: the earliest ledger entry (2026-11-20, run #30) already documents apps stuck in `CREATING_VOLUME` due to a hung containerd unpack/snapshot-commit, and it has appeared in nearly every nightly run since (173 matching lines across all entries through 2026-12-05).

**Root cause:** `dns-test-app`'s volume creation (`CreateVolume` for `a5806c44-76ba-4eee-960a-5a6f25f8a704#0`, logged at 05:22:41) never progressed — `zedagent` has logged "`FileLocation is empty`" continuously for 6+ minutes, and live inspection shows zero containerd snapshots, images, or tasks exist in the `eve-user` namespace, confirming the image unpack never completed. The device's `/proc/pressure/io` currently shows severe I/O pressure (avg10 ≈ 85%, both `some` and `full`), consistent with the device being stalled on I/O rather than CPU (the broker host itself looks healthy: 48% memory assigned, 1% CPU). This is the same containerd-unpack-stall signature documented repeatedly in `live-ledger.md` going back to at least 2026-11-20 (run #30), and reappeared multiple times within this very run (TestAppNICsSuite and other TestDeviceConnectivitySuite tests all failed identically with apps stuck in `CREATING_VOLUME`) — so this is a known, recurring environment issue, not a new regression, and it shares the same root cause as the other `CREATING_VOLUME` failures already logged in this run.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x173d7daacc40
to receive something.
```

##### Claude's conclusion

Host is healthy (1% CPU, 48% RAM assigned), ruling out infra contention. This confirms a product/test-timing issue, not environment overload.

Root cause: Live device state confirms this is the known "DPC cutover race / budget too tight" that has recurred for `TestMgmtTrafficRoutedViaApp`. The migrated DPC (applied 05:58:17, static `10.60.20.5`/gw `10.60.20.150` on eth1, routing mgmt traffic through `mgmt-gw-app`'s NAT) genuinely failed to reach the controller — `/persist/status/nim/DevicePortConfigList/global.json` shows it stuck in `State:2` (FAIL) with `LastError: "All attempts to connect to adam.evetest:443/...: context deadline exceeded"`, not finally declared failed until 06:02:14 — a full 3m57s after the config was applied, well past the test's 180s budget (which expired at 06:01:17). `nim` only recovered by falling back to the pre-migration DHCP DPC (index 0), which itself didn't succeed until 06:03:35, as confirmed live (`ip addr`/`ip route` on the device still show the original DHCP leases `10.60.10.104`/`10.60.20.127`, not the migrated static addresses). This does not share a root cause with the earlier `TestDNSFunctionality` failure in this run (a containerd-unpack/volume stall, unrelated mechanism). Per `live-ledger.md`, this is a known, recurring issue for this exact test and checkpoint ("mgmt path migrated to the gateway app"): it previously tripped the same checkpoint in run #101 (2026-12-04), and the broader "DPC cutover race" class at this test has recurred since at least run #35 (2026-11-21) — so this is a continuation of a long-standing, unfixed timing race in the test/product, not a new regression.
#### TestVLANSubinterfaces

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: vlan10 IP in 172.22.10.0/24, vlan20 IP in 172.22.20.0/24, eth0 IP in 192.168.77.0/24
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"ZWNRJH2Q" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" dns:{} ipv4_up:true networkErr:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1796537338 nanos:132323229} severity:SEVERITY_ERROR} localName:"eth0" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan10" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796537338 nanos:138215977}} localName:"vlan10" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan20" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true networkErr:{timestamp:{seconds:1796537338 nanos:132123482}} localName:"vlan20" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageShared} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/hostfs" total:267} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/status"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd11"} storageList:{device:"nbd9"} storageList:{device:"nbd8"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd10"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd12"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd2"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"vda" total:65536} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd3"} storageList:{device:"nbd14"} bootTime:{seconds:1796537161} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"3476a2c5-95b3-471c-b0fd-6288f7b02dbd" lastRebootReason:"NORMAL: First boot of device - at 2026-12-06T06:06:33.018166059Z" lastRebootTime:{seconds:1796537193 nanos:18166059} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796537277 nanos:980711461} lastSucceeded:{seconds:1796537338 nanos:138273174} ports:{ifname:"eth0" name:"ethernet0" free:true dhcpType:4 subnet:"<nil>" proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1796537338 nanos:132323229} severity:SEVERITY_ERROR} usage:PhyIoUsageShared networkUUID:"b3ecabf4-c2e5-4503-ad67-481051be92eb" mtu:1500} ports:{ifname:"vlan10" name:"vlan10" isMgmt:true free:true dhcpType:4 subnet:"172.22.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796537338 nanos:138215977}} networkUUID:"b3ecabf4-c2e5-4503-ad67-481051be92eb" mtu:1500} ports:{ifname:"vlan20" name:"vlan20" free:true dhcpType:4 subnet:"172.22.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796537338 nanos:132123482}} networkUUID:"b3ecabf4-c2e5-4503-ad67-481051be92eb" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796537268 nanos:752490931} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"L4~\xc0]\xa13{\x0b#%b\xa7\x91,\xfa Q\x03)\xd2WX\x90\xe7h4@\xb9i\x84\xc8" sha_tls_root_ca:"L4~\xc0]\xa13{\x0b#%b\xa7\x91,\xfa Q\x03)\xd2WX\x90\xe7h4@\xb9i\x84\xc8"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

This confirms the current network model matches the test's final VLAN config. I have enough evidence to conclude.

###### Root cause

This is the identical mechanism documented twice before in `live-ledger.md` for `TestVLANSubinterfaces` (2026-11-25, run #55, and 2026-12-05, run #106 — the previous nightly run): the test's DPC (vlan10/vlan20 mgmt-capable, eth0 non-mgmt on the untagged `192.168.77.0/24` segment) was applied around 06:07:57–06:08:06, and vlan10/vlan20 obtained correct DHCP leases (`172.22.10.15`/`172.22.20.15`) by 06:08:58 as `nim` released and re-requested dhcpcd on eth0 (`--release eth0` at 06:08:04, `--request ... eth0` at 06:08:06). But eth0 never got a lease: its `DeviceNetworkStatus` error (`interface eth0: no suitable IP address available`) has been frozen at `last-failed: 06:08:58.132323229Z` through the full 5-minute test window (matching the exact timestamp in the failure report), and live `ip addr show eth0` on the device shows no IPv4 address at all. On the SDN side, `dhcpsrv-network-untagged.log` for the untagged `192.168.77.0/24` segment (serving eth0) started at 06:08:11 — right in the middle of the device's dhcpcd release/re-request window — and shows **zero** DHCP transactions ever received from the device, only periodic housekeeping entries, confirming eth0's DHCPDISCOVER never reached the SDN's untagged dnsmasq.

This is the same `eth0`-DHCP-vs-SDN-network-model-switch race recorded as a known/recurring issue in the ledger for this exact test, first seen 2026-11-25 (run #55) and recurring in the immediately preceding nightly run, 2026-12-05 (run #106) — same mechanism both times (eth0 left without any IP while vlan10/vlan20 succeed). It does not share a root cause with the earlier `TestDNSFunctionality` or `TestMgmtTrafficRoutedViaApp` failures already recorded in this run's `live-investigation.md` (those are a containerd-unpack-stall and a DPC-cutover-timeout respectively — both unrelated mechanisms).

## [2026-12-05 -- 0.0.0-13.4-stable-89d22b17 (run #106)](https://github.com/lf-edge/eve/actions/runs/47481513448)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/106/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"L195RAHA" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796447333 nanos:649703253}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd15"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd11"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd4"} storageList:{device:"nbd13"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd1"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/hostfs" total:267} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd5"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd6"} storageList:{device:"nbd0"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/config" total:1} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist" total:63153 storageLocation:true} bootTime:{seconds:1796447180} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"3e6d8bc4-c727-4964-acf7-c7114fcb0f93" lastRebootReason:"NORMAL: First boot of device - at 2026-12-05T05:06:46.494472866Z" lastRebootTime:{seconds:1796447206 nanos:494472866} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796447293 nanos:218389303} lastSucceeded:{seconds:1796447333 nanos:649764014} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796447333 nanos:649703253}} usage:PhyIoUsageMgmtAndApps networkUUID:"6c7ac4f4-19a9-4984-b6fa-ccca27974350" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796447278 nanos:31926842} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"|D\xe4S\x84\xa0\xc4\xf9qE\xb6\x0cd\x1a'r\x7f\x95\xb4\xe9#\xa9&\x8b\xbfZs\xde<\x06oy" sha_tls_root_ca:"|D\xe4S\x84\xa0\xc4\xf9qE\xb6\x0cd\x1a'r\x7f\x95\xb4\xe9#\xa9&\x8b\xbfZs\xde<\x06oy"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

This confirms the same known pattern exactly.

**Root cause:** `checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:08:14.292 (boot+~28s) and hit `getMacAddr: Can't find ifname eth1` (`domainmgr.go:3481`), leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since this is a one-shot lookup that's never retried. Live `dmesg` confirms why: the kernel renamed `eth1 → keth1` at boot+28.4s (NIM reconfiguring it for passthrough) and only renamed it back `keth1 → eth1` at boot+114.4s — domainmgr's scan landed right inside that ~86s rename window. This is the identical, already-diagnosed `domainmgr`/kernel-interface-rename race for `TestNetworkAdapterPassthrough` documented in the ledger, which has recurred in essentially every nightly run since 2026-11-20 (run #30), most recently the immediately preceding nights (2026-12-03 run #96, 2026-12-04 run #101) with byte-for-byte the same symptom. This is the only test failure in this run, so there's nothing else here to share a root cause with, and no PR diff was supplied, so this is a long-standing, known/unfixed product race rather than a new regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestVLANSubinterfaces

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: vlan10 IP in 172.22.10.0/24, vlan20 IP in 172.22.20.0/24, eth0 IP in 192.168.77.0/24
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"EY31238Z" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" dns:{} ipv4_up:true networkErr:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1796450680 nanos:776790924} severity:SEVERITY_ERROR} localName:"eth0" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan10" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796450680 nanos:782635887}} localName:"vlan10" proxy:{}} network:{macAddr:"da:39:78:d0:19:f2" devName:"vlan20" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true networkErr:{timestamp:{seconds:1796450680 nanos:776601644}} localName:"vlan20" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageShared} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"vda" total:65536} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd8"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd15"} storageList:{device:"nbd12"} storageList:{device:"nbd10"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd0"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd2"} storageList:{device:"nbd4"} storageList:{mountPath:"/hostfs" total:267} storageList:{mountPath:"/" total:3908} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd9"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/certs"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/config" total:1} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/vault/downloader"} bootTime:{seconds:1796450494} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"0b7dd8ad-f24e-43a7-b186-b2d26e4af122" lastRebootReason:"NORMAL: First boot of device - at 2026-12-05T06:02:05.062712157Z" lastRebootTime:{seconds:1796450525 nanos:62712157} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796450620 nanos:983028586} lastSucceeded:{seconds:1796450680 nanos:782697904} ports:{ifname:"eth0" name:"ethernet0" free:true dhcpType:4 subnet:"<nil>" proxy:{} macAddr:"da:39:78:d0:19:f2" dns:{} up:true err:{description:"interface eth0: no suitable IP address available" timestamp:{seconds:1796450680 nanos:776790924} severity:SEVERITY_ERROR} usage:PhyIoUsageShared networkUUID:"b006e738-7731-4413-917e-5caac8e31548" mtu:1500} ports:{ifname:"vlan10" name:"vlan10" isMgmt:true free:true dhcpType:4 subnet:"172.22.10.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.10.15" defaultRouters:"172.22.10.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796450680 nanos:782635887}} networkUUID:"b006e738-7731-4413-917e-5caac8e31548" mtu:1500} ports:{ifname:"vlan20" name:"vlan20" free:true dhcpType:4 subnet:"172.22.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.22.20.15" defaultRouters:"172.22.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796450680 nanos:776601644}} networkUUID:"b006e738-7731-4413-917e-5caac8e31548" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796450603 nanos:435560774} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\xed\xe5\x1c\xd6\xc6\xf2\x1f\xd1!\x9aܣս\xb8)\xda\x05Zڗ\xdb\x1dW\xeb0*\xe8\x8b\x0f\xb7l" sha_tls_root_ca:"\xed\xe5\x1c\xd6\xc6\xf2\x1f\xd1!\x9aܣս\xb8)\xda\x05Zڗ\xdb\x1dW\xeb0*\xe8\x8b\x0f\xb7l"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

This is the exact same failure signature documented once before in the ledger. Live evidence on device `edge-dev`: `ip -4 addr show eth0` returns nothing (no IP at all), while a `dhcpcd: eth0 [ip4]` process (PID 5477) is still alive since boot. Device logs show the device first booted with a transient "lastresort" DPC that put eth0 at `172.20.20.123/24` (06:02:05), then at 06:03:49 zedagent applied the real test DPC (eth0 non-mgmt on the untagged segment, vlan10/vlan20 as mgmt-capable tagged ports) and restarted dhcpcd on all three interfaces. vlan10 and vlan20 obtained correct leases (`172.22.10.15`/`172.22.20.15`) within seconds, but eth0 has logged `interface eth0: no suitable IP address available` continuously from 06:03:52 through at least 06:09:43 (well past the 5-minute test timeout). On the SDN side, `dhcpsrv-network-untagged.log` (serving `192.168.77.0/24`, the subnet eth0 is expected to land in) shows **zero** DHCP transactions ever received from the device — only periodic housekeeping entries — confirming eth0's DHCPDISCOVER never reached the untagged network's dnsmasq. Because vlan10 is mgmt-capable and succeeded, the overall DPC was declared `DPC_SUCCESS` at 06:04:56, masking eth0's permanent failure for the rest of the run.

This is a known, recurring issue: the ledger records an essentially identical `TestVLANSubinterfaces` failure on 2026-11-25 (run #55) — eth0 stuck with "no suitable IP address available" while vlan10/vlan20 succeed, attributed to a race between the SDN network-model switch (from the pre-test/lastresort config to the VLAN model) and the device's DHCP re-acquisition on the untagged port. It has not recurred between then and now in the ledger, but today's run reproduces the same mechanism almost exactly (this time eth0 ends up with no IP at all rather than a stale offer, but the root dynamic — eth0's DHCP traffic never reaching the untagged dnsmasq during/after the model switch — is the same). It does not share a root cause with this run's other recorded failures (`TestIntermittentConnectivity`'s SSH-timeout/SIGPIPE issue), which is an unrelated mechanism.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestFlowLog

##### Failure

```
timed out after 5m0.000644725s (excluding download) waiting for app "a07b7e48-1c5c-44e9-9d5d-ac96c48f3278" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence confirms a hung OCI tag-resolve call, not a dead device or unreachable registry. Device logs show `downloader` created the resolve config for `lfedge/evetest-ubuntu-ctr:1.0` at 05:24:22.230 and `zedbox` logged `manifestsDescImg(192.168.170.2:5000/lfedge/evetest-ubuntu-ctr:1.0) getting image ref` at 05:24:22.232 — and then **never logged again** for that request through the 5-minute timeout and up to my live check (~05:30). Right now the device is healthy and idle (`nproc=1`, load 0.14, no swap/CPU pressure), there is no active TCP connection from `zedbox` to the registry (`ss -tn` shows nothing to 192.168.170.2:5000), and a manual `curl` from the device to the same registry/tag endpoint succeeds instantly (`200`, 0.24s) — so the registry was reachable and fast, but the specific resolve goroutine simply stalled and never returned/retried/logged. `evetest broker status` also shows a healthy, non-oversubscribed host (10% CPU, no swap), ruling out environment contention.

This is the same failure signature already documented twice in this run's ledger for the `TestFlowLog`/`TestSwitchNetInstanceACLsWithFlowLog` family hanging in `RESOLVING_TAG` against the same registry `192.168.170.2:5000`, with the conclusion each time being a transient stall in the OCI tag-resolve call that `downloader`'s stall-detector (`maxStalledTime`, 600s default) can never catch before the test's fixed 5-minute timeout. The ledger traces this exact `RESOLVING_TAG` manifestation back to 2026-11-20 (run #30), so it is a known, recurring (though less frequent than the `CREATING_VOLUME`-under-oversubscription class) issue, not a new regression — this is at least the third recorded occurrence of it.

## [2026-12-04 -- 0.0.0-13.4-stable-89d22b17 (run #101)](https://github.com/lf-edge/eve/actions/runs/47270593325)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/101/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"VRL1V3S6" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796360939 nanos:524738945}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd2"} storageList:{device:"nbd5"} storageList:{device:"nbd6"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd10"} storageList:{mountPath:"/config" total:1} storageList:{device:"nbd9"} storageList:{mountPath:"/" total:3908} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd13"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd8"} storageList:{device:"nbd3"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/hostfs" total:267} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd0"} storageList:{device:"nbd1"} storageList:{device:"vda" total:65536} bootTime:{seconds:1796360786} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"b4c58926-747f-4bd3-968d-95e7c738df75" lastRebootReason:"NORMAL: First boot of device - at 2026-12-04T05:06:52.251621038Z" lastRebootTime:{seconds:1796360812 nanos:251621038} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796360899 nanos:679240818} lastSucceeded:{seconds:1796360939 nanos:524786295} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796360939 nanos:524738945}} usage:PhyIoUsageMgmtAndApps networkUUID:"ff414fd6-4205-4dc5-b568-a3bc5ca13650" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796360884 nanos:949385446} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x88[yt\xa8\x10\x8f2\xa4\xb9D\xce\x04\x02\x10\x906\xa9\x06\x81\xc8Ŋ\x93\x8fy9ٰ\xe0X\x86" sha_tls_root_ca:"\x88[yt\xa8\x10\x8f2\xa4\xb9D\xce\x04\x02\x10\x906\xa9\x06\x81\xc8Ŋ\x93\x8fy9ٰ\xe0X\x86"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

Host resources look fine (low CPU, no swap pressure, memory headroom), so this isn't environment-induced — it's a genuine timing race.

**Root cause:** Live device logs show `checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:08:20.841 (boot+~88.6s) and immediately failed with `getMacAddr: Can't find ifname eth1` (domainmgr.go:3481), leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since this is a one-shot, non-retried lookup. Device `dmesg` confirms the kernel had renamed `eth1 → keth1` at boot+27.9s (NIM preparing it for passthrough) and only renamed it back `keth1 → eth1` at boot+114.5s, so the scan landed squarely inside that ~87s rename window. This is byte-for-byte the same `domainmgr`/kernel-interface-rename race documented extensively in the ledger, recurring in essentially every nightly run since 2026-11-20 (run #30) through yesterday's run #96 (2026-12-03) — it's the only failure in this run, so nothing else to correlate it with, and no PR diff was supplied for a relatedness judgment. Broker status shows the host is healthy (low CPU/load, no swap pressure, ample memory/storage), ruling out environment contention as a contributing factor.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3a08f3c01dc0
to receive something.
```

##### Claude's conclusion

###### Root cause

Live device logs confirm this is the same timing/budget race documented repeatedly in the ledger for `TestMgmtTrafficRoutedViaApp` at this exact checkpoint, not an infra or product regression. The migrated DPC (eth1 static `10.60.20.5`/gw `10.60.20.150`, the mgmt-gw-app NAT path) was verified `DPC_SUCCESS` at 05:41:53 — just 2 seconds before the test applied the firewall-restricting SDN network model at 05:41:55 — but that "success" also masked EVE's stale, still-live direct lease on eth0 (`10.60.10.104`). `nim` then went idle and did not re-run `TestConnectivity` again until a `PendTimer` fired at 05:45:17 (a ~3m24s gap), at which point it found both eth0 (now blocked by the new firewall rules, `context deadline exceeded`) and eth1 (`no DNS server available`) failing, didn't fully fail the DPC and cut over to the clean fallback DPC (index 0, real DHCP on both ports) until 05:45:57, and didn't get a working connection again until 05:46:13 — well past the test's 180s/05:44:55 deadline. `evetest broker status` shows a healthy, non-contended host (1% CPU load, 33% RAM assigned), ruling out environment contention as a factor.

Per `live-ledger.md`, this is a **known, recurring issue**: `TestMgmtTrafficRoutedViaApp` has failed with this same "DPC cutover race / idle-retry budget too tight" mechanism at this precise "firewall restricted, check 1/2" checkpoint before (dating back to at least run #35 on 2026-11-21, recurring in run #66 on 2026-11-27, and again in a prior entry in this same ledger file), always driven by the same stale-fallback-interface-masking-then-long-idle-retry pattern. This run's instance is simply another occurrence of that long-standing race, not a new problem.

## [2026-12-03 -- 0.0.0-13.4-stable-89d22b17 (run #96)](https://github.com/lf-edge/eve/actions/runs/47039337888)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/96/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"Y8CDR6BJ" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796274526 nanos:40216297}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd7"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd4"} storageList:{device:"nbd11"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd2"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd6"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd5"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd12"} storageList:{device:"nbd14"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd8"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/hostfs" total:267} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} bootTime:{seconds:1796274386} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-89d22b17-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"7582394c-2d76-456f-824a-478120032a59" lastRebootReason:"NORMAL: First boot of device - at 2026-12-03T05:06:51.030330424Z" lastRebootTime:{seconds:1796274411 nanos:30330424} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796274484 nanos:758258807} lastSucceeded:{seconds:1796274526 nanos:40264446} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796274526 nanos:40216297}} usage:PhyIoUsageMgmtAndApps networkUUID:"642a48b8-bd19-4f95-a697-40ae7cea7026" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796274472 nanos:924512045} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"f>E\xe1H8V\xa8\x1e\xaf>\x1f\x9a\xfd\xbe\xc3JV\x99\x17\x12\x9e\xd8zH\x8f\x1c=\x02\x94\xa8\xcf" sha_tls_root_ca:"f>E\xe1H8V\xa8\x1e\xaf>\x1f\x9a\xfd\xbe\xc3JV\x99\x17\x12\x9e\xd8zH\x8f\x1c=\x02\x94\xa8\xcf"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

Confirmed: identical signature to the known recurring race.

**Root cause:** `domainmgr.checkAndFillIoBundle(1 eth1 ethernet1)` ran once at boot+~105s (05:08:06.42) and hit `getMacAddr: Can't find ifname eth1`, leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since this one-shot lookup is never retried. Live `dmesg` confirms why: the kernel renamed `eth1 → keth1` at boot+26.7s (NIM reconfiguring it for passthrough) and didn't rename it back `keth1 → eth1` until boot+100s, so the single scan landed just before the rename-back completed — the same `domainmgr`/kernel-interface-rename race documented repeatedly in the ledger. This is a **known, heavily recurring issue** dating back to at least 2026-11-20 (run #30), having recurred in essentially every nightly run since (including the immediately preceding night, 2026-11-29/30), and this is the only failure in this run so there's nothing else to share the root cause with. No PR diff was supplied, so this is a long-standing unfixed product race, not a new regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3122486f1880
to receive something.
```

##### Claude's conclusion

Enough evidence gathered. Summary:

**Root cause:** This is a self-healing timing/budget race in the test itself, not a device or infrastructure bug. Live device logs show `nim` applied the Phase 4 migrated DPC (static `10.60.20.5`/gw `10.60.20.150` on eth1, no IP on eth0) at 05:47:06, but that DPC failed verification (`DPC_FAIL_WITH_IPANDDNS` at 05:47:38) after the expected one-time interface-cutover hiccup; it then fell back to the old pre-migration DHCP DPC, which *also* failed (`DPC_FAIL` at 05:48:29, `Ports [ethernet1] are not ready` since eth1 was already reconfigured). With both DPCs exhausted, `nim` dropped into the normal `testConnectivityToCloud` idle loop, which only retries every `timer.port.testinterval`=60s — it took two full 60s idle cycles (05:48:29→05:49:29→05:50:29) before actually re-testing the migrated DPC, which then succeeded immediately (dhcpcd got the static lease, and the controller saw the device reconnect from the app's NATed WAN IP `10.60.10.150` at 05:50:36, confirmed live by successful `curl`/`ping`/DNS to the controller right now). Total elapsed from migration to reconnection was ~210s, versus the test's `infoTimeout` budget of 180s — the code's own comment anticipates "the migrated DPC... retried at least twice at the 1 min floor," but here *both* the new and the fallback DPC failed outright before any idle-retry cycle even started, consuming two full minute-long idle windows instead of the one the budget math assumed.

This doesn't share a root cause with other failures in this run (the ledger's `CREATING_VOLUME`/CPU-oversubscription class, or NI-port-label races) — live `evetest broker status` also shows a healthy, non-oversubscribed host (72% RAM, 11% CPU load), ruling out infra contention this time. Per `live-ledger.md`, `TestMgmtTrafficRoutedViaApp` has failed with this same general "DPC cutover race / budget too tight" mechanism before, but always at the later "firewall restricted, check 1/2" checkpoint (runs #35, #66, and the entry at line 1563 of the ledger); this is the first recorded occurrence of it tripping the earlier "mgmt path migrated to the gateway app" checkpoint instead — so it's the same known, recurring race class (dating back to at least 2026-11-21, run #35) manifesting one phase earlier than previously seen, rather than a brand-new issue.

No PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000128507s (excluding download) waiting for app "0516b470-8045-4a52-988f-1243f643bc55" (acl-app-2) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

The device itself is idle (load average ~0, not CPU-starved), confirming this is not the usual oversubscription pattern.

**Root cause:** `acl-app-2`'s content-tree resolve never completed. Device logs show `volumemgr` added a resolve config for datastore `c32ce985-f0c2-4da7-ad13-751a5e7bb95f` (acl-app-2's registry datastore) at 05:14:26.857, and `downloader` immediately logged `oci syncOp for ... filename: <lfedge/evetest-ubuntu-ctr:1.0>, downloadURL: <192.168.170.2:5000>` at 05:14:26.866 — and then never logged anything further for that resolve request for the rest of the 5-minute window (confirmed via live `evetest eve logs`, still stuck at `ActiveFileLocation is empty` through 05:19:39+). Critically, a concurrent resolve for `acl-app-1`'s datastore (`2cbd30ca-...`) issued at essentially the same instant (05:14:26.865) against the same registry URL completed successfully within ~0.5s (`handleResolveStatusImpl` at 05:14:27.331), so this was a one-off stall on that specific tag-resolve call, not a dead registry or dead device — both the device (`uptime`/`nproc` show idle, load ~0) and the broker host (`farfalle`→now `r660xs`, 2% CPU, 49% RAM, no swap) are healthy, ruling out the usual CPU/IO-oversubscription class that dominates this ledger.

This is the identical failure signature documented once before in the ledger: `TestFlowLog` hit the exact same `RESOLVING_TAG` hang against the same registry (`192.168.170.2:5000`) on 2026-11-20 (run #30), where the conclusion was that `downloader`'s stall-detector (`maxStalledTime`, default 600s) can never fire before the test's fixed 5-minute timeout, guaranteeing a failure whenever an OCI tag-resolve call stalls transiently. For this specific test (`TestSwitchNetInstanceACLsWithFlowLog`), the ledger only shows prior failures via the unrelated `CREATING_VOLUME`/unpack-stall class (2026-11-22, 2026-11-29), so this exact `RESOLVING_TAG` manifestation is new to this test, but it's a recurrence of that broader known, pre-existing OCI-resolve-stall class rather than a new bug.

## [2026-12-01 -- 0.0.0-13.4-stable-2fb4f665 (run #86)](https://github.com/lf-edge/eve/actions/runs/46579761235)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/86/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 26.135s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"7d11974c-be94-4e6d-b0e4-7499e70ed811" networkVersion:"1" instType:2 displayname:"multi-port-ni" activated:true CurrentUplinkIntf:"ethernet0" ports:"ethernet0" ports:"ethernet1" ports:"ethernet2" ports:"ethernet3" bridgeNum:1 bridgeName:"bn1" bridgeIPAddr:"10.50.0.1" ipAssignments:{macAddress:"00:16:3e:06:00:01" ipAddress:"10.50.0.1"} assignedAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByAppUUID:"4ed4b259-71ca-4335-bf79-966a87584c45" ioAddressList:{macAddress:"da:39:78:d0:19:f2"}} assignedAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByAppUUID:"4ed4b259-71ca-4335-bf79-966a87584c45" ioAddressList:{macAddress:"1e:68:56:62:e1:30"}} assignedAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByAppUUID:"4ed4b259-71ca-4335-bf79-966a87584c45" ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}} assignedAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByAppUUID:"4ed4b259-71ca-4335-bf79-966a87584c45" ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}} networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port" timestamp:{seconds:1796103725 nanos:557668407} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500 ip_routes:{destination_network:"0.0.0.0/0" gateway:"10.40.40.1" port:"ethernet3"} ip_routes:{destination_network:"0.0.0.0/0" gateway:"192.168.30.1" port:"ethernet2"} ip_routes:{destination_network:"0.0.0.0/0" gateway:"172.28.20.1" port:"ethernet1"} ip_routes:{destination_network:"0.0.0.0/0" gateway:"172.22.10.1" port:"ethernet0"} ip_routes:{destination_network:"10.40.40.0/24" port:"ethernet3"} ip_routes:{destination_network:"172.22.10.0/24" port:"ethernet0"} ip_routes:{destination_network:"172.28.20.0/24" port:"ethernet1"} ip_routes:{destination_network:"192.168.30.0/24" port:"ethernet2"}
```

##### Claude's conclusion

Live evidence confirms this is the identical, well-known transient NI-error race already documented repeatedly in the ledger for this same test. `gotest.json` shows `multi-port-ni` going `UNSPECIFIED → ERROR` at 05:42:08.687 (static routes for `internet`/`httpserver` not yet resolved to a port), and then self-healing `ERROR → ONLINE` just ~4s later at 05:42:12.649. Live `evetest eve ni-info multi-port-ni` right now confirms the NI is currently `ZNETINST_STATE_ONLINE` with both static routes (`internet`→default route, `httpserver`→`10.88.88.0/24`) correctly pinned to `ethernet0` and all connected-subnet routes present — exactly the condition the test was waiting for.

This is the same test-harness bug flagged repeatedly in the ledger: `TestLocalNIWithMultiplePorts` uses `.StopIf(niHasError)`, which fails fast on this harmless, self-healing zedrouter/NIM port-settling race instead of tolerating it the way `netinst_test.go`'s analogous checks deliberately do. It's a known/recurring issue going back to at least 2026-11-21 (run #35), recurring again on 2026-11-24 (run #50) and 2026-11-30 (run #81) — this is at least the fourth recorded occurrence of the identical signature, not a new product regression. No other failure is reported in this run's `gotest.json` to share a root cause with.

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```
timed out after 5m0.000180264s (excluding download) waiting for app "6eaa114a-d11c-4d74-aeac-faf4ab871b88" (intermittent-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This confirms it: `UnpackClientImage`/`CreateVolume` began at 06:28:10, never progressed (`FileLocation is empty` logged continuously through now, live, confirmed at 06:33:29 — well past the 06:32:33 timeout), with zero containerd snapshots ever created, matching this run's `broker status` showing `farfalle` at 102% host-memory oversubscription and the device's `nproc=1`/`vmstat` I/O-blocked signature seen identically in every other `CREATING_VOLUME` failure this run.

**Root cause:** `intermittent-test-app`'s volume (`c2eee840-805c-4091-91e1-219d8fb3d4a8`) entered `CreateVolume`/unpack at 06:28:10 and never progressed — `ctr -n eve-user-apps snapshots ls`/`tasks ls` are both completely empty (zero snapshot activity, not even a partial unpack), and `zedagent` is still logging `FileLocation is empty` every ~15s live, well past the 06:32:33 failure. This is the identical signature documented dozens of times in `live-ledger.md`: `edge-dev` shows `nproc=1` against its configured 4 vCPUs, `vmstat` shows a process perpetually blocked on I/O (`b=1-4`, `wa`≈21-25%), and `evetest broker status` shows the host `farfalle` running 13/16 VMs at 102% of host RAM assigned with 1.9 GiB swap in use — the same CPU/memory oversubscription signature seen in essentially every other `CREATING_VOLUME` timeout this run (`TestDHCPIPv4Only`, `TestDNSFunctionality`, etc., all passed, so this is isolated to this one test, not a shared in-run issue). This is a **known, heavily recurring issue** per the ledger — the `CREATING_VOLUME`/containerd-unpack-stall-under-host-oversubscription class has appeared dozens of times going back to at least 2026-11-20 (run #30), including a zero-snapshot-progress variant (same as here) seen before in run #76. This is an infrastructure/environment contention issue, not a product regression — no PR diff was supplied for this investigation, so no relatedness judgment applies.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```
timed out after 5m0.000229726s (excluding download) waiting for app "1123ef1d-44c2-49ed-8ea4-aa6144f361e7" (mgmt-gw-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This confirms the pattern: `ActiveFileLocation is empty`/`FileLocation is empty` for volume `09a542e0-...#0` of `mgmt-gw-app` (1123ef1d-...), logged continuously and still live at 06:45:41 — well past the 06:30-ish deadline — with zero containerd snapshots/tasks ever created (`ctr -n eve-user-apps snapshots ls`/`tasks ls` both completely empty). The device's `nproc` reports only 1 usable CPU against its configured 4 vCPUs, with `vmstat` showing a process perpetually blocked on I/O (`b=1`, `wa`≈19-26%, load average 3.55) — the same CPU-starvation signature as every other `CREATING_VOLUME` failure.

**Root cause:** `mgmt-gw-app`'s volume unpack never produced a single containerd snapshot and `zedagent` is still logging `FileLocation is empty` live, well past the test's 5-minute deadline, while the device is CPU-starved (`nproc=1` vs. 4 configured) and I/O-blocked. This is the identical `CREATING_VOLUME`/containerd-unpack-stall-under-host-oversubscription class already recorded multiple times in this run's `live-investigation.md` (`TestDNSFunctionality`, `TestPortFailover`, etc.) — same guest-starvation signature, though the broker (`farfalle`, 86% host RAM assigned, 11/14 VMs, 1.9 GiB swap, load 6.4-7.2) is somewhat less oversubscribed than in the most severe prior instances, so contention is more likely concentrated at this VM's own CPU scheduling rather than pure broker-wide memory pressure. This is a **known, heavily recurring issue**: `live-ledger.md` shows `TestMgmtTrafficRoutedViaApp`/`mgmt-gw-app` failing with this exact `CREATING_VOLUME` timeout signature as recently as last night's run #81 (2026-11-30), and the broader class has recurred across nearly every nightly run since at least 2026-11-20 (run #30). This is an infrastructure/environment contention issue, not a product regression.
#### TestVLANSubinterfaces

##### Failure

```
timed out after 5m0.000135849s (excluding download) waiting for app "49193121-fff5-4ef6-be2b-905f9bf29433" (vlan20-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

`vlan20-app`'s volume (`8127a918-c37d-4876-9396-14842c292f53#0`, image `evetest-ubuntu-ctr@sha256:333e5cba...`) entered `CreateVolume`/`UnpackClientImage` at 06:51:48 and has still made zero unpack progress at my live check (06:56:50+) — `zedagent` is still logging `FileLocation is empty` every ~15-20s, and `ctr -n eve-user-apps snapshots ls`/`tasks ls` on the device are both completely empty (no snapshot, no unpack task ever started). The device itself shows `nproc=1` despite being provisioned for 4 vCPUs, with `vmstat` showing a process perpetually blocked on I/O (`b=1-2`, `wa`≈23-29%) — guest-level CPU/IO starvation, even though the broker (`farfalle`) is only moderately loaded this time (9/12 VMs, 70% RAM assigned, load 4.2-5.6 across 40 CPUs, 3% CPU used), so the contention appears concentrated on this VM's own scheduling rather than broker-wide pressure.

This is the identical `CREATING_VOLUME`/containerd-unpack-stall-under-CPU-starvation class already recorded twice in this run's `live-investigation.md` (`TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`), so it shares the same root cause. Per the ledger, this is a known, heavily recurring issue — the broader class has appeared in nearly every nightly run since at least 2026-11-20 (run #30), and `TestVLANSubinterfaces` specifically has failed with this exact `CREATING_VOLUME`-under-oversubscription signature twice before, in run #76 (2026-11-29) and run #71 (2026-11-28) — it also failed once earlier (run #55, 2026-11-25) but with a different mechanism (a DHCP-offer/SDN-model-switch race). This is an infrastructure/environment contention issue, not a product regression.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.001102877s (excluding download) waiting for app "d87d3671-c23e-47a2-8460-dae514c0d7c7" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection on `edge-dev` confirms `ping1`'s volume creation is genuinely stuck, not just slow to report: `volumemgr` logged `CreateVolume(d6fa4d6d-6825-4d3c-9295-23f9b18f77c9#0)` for `ping1-root` at 06:20:20.898 (immediately alongside two sibling volume creations for `pong`/`ping2` at 06:20:20.429 and 06:20:21.488, all from the same base image `sha256:333e5cba9272...`), and there has been **zero** forward progress on it since — no further `doUpdateVol`/unpack/completion log lines through my live check at 06:26, just periodic unrelated disk-metric housekeeping. Unusually, the user-apps containerd namespace (`ctr -n eve-user-apps snapshots/content/tasks ls`) is completely empty, meaning the unpack hasn't even reached containerd yet, consistent with the volume-creation worker being starved rather than merely slow. The guest shows the classic oversubscription signature live: `nproc=1` despite 4 configured vCPUs, load average 5.99–6.91, and `vmstat` showing a process blocked on I/O (`wa`≈24-25%). `evetest broker status` corroborates environmental contention: host `farfalle` is running 12/16 VMs at 89% of host RAM assigned with 1.9 GiB swap in use.

This is a **known, heavily recurring issue** per `live-ledger.md`: this exact test (`TestMoveAppBetweenNIs`, `ping1` stuck in `CREATING_VOLUME` due to concurrent same-image volume creations under host CPU/IO oversubscription) has appeared repeatedly going back to at least 2026-11-20 (run #30), and the broader `CREATING_VOLUME`-timeout class has hit many other suites (`TestLocalNI`, `TestLimitedIPSpace`, `TestFlowLog`, etc.) nearly every nightly run since — an infrastructure/environment contention issue, not a product regression. No PR diff was supplied for this investigation, so no relatedness judgment applies.
#### TestLimitedIPSpace

##### Failure

```
timed out after 5m0.000718681s (excluding download) waiting for app "2b6b7e65-1b96-487e-9eff-9cff92675532" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Live inspection confirms `app1` (`2b6b7e65-...`) was not truly hung — it was still slow-moving through `CREATING_VOLUME`→`INSTALLED`→`RUNNING` live while I watched, reaching `RUNNING` with `bootTime` 06:47:11Z, i.e. shortly after the 5-minute (download-excluded) deadline had already fired. `evetest eve ssh "uptime; nproc; vmstat"` shows the device guest exposing only `nproc=1` despite being configured for 4 vCPUs, load average ~2.3–2.6, and `vmstat` with a process perpetually blocked on I/O (`b=1`, `wa`≈23-25%) — the identical CPU-oversubscription signature seen in every other failure this run. `evetest broker status` corroborates environmental contention: host `farfalle` is running 11/14 VMs at 86% of host RAM assigned with 1.9 GiB swap in use.

This shares the exact same root cause as the earlier `TestMoveAppBetweenNIs` failure already recorded in `live-investigation.md` for this run (containerd image unpack stalling under host CPU/IO contention, not a true hang, just finishing past the fixed 5-minute timeout). It is also a known, heavily recurring issue per `live-ledger.md`: this exact test, `TestLimitedIPSpace`, has failed with this identical `CREATING_VOLUME`-timeout signature going back to at least the 2026-11-20 nightly (run #30), and again in last night's run (2026-11-30, run #81) — an established, long-standing infrastructure/environment contention issue, not a product regression.
#### TestFlowLog

##### Failure

```
timed out after 5m0.000853596s (excluding download) waiting for app "0a549579-810a-4553-aa8f-291fad620abc" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms `flowlog-test-app` (`0a549579-...`) is genuinely stuck in `CREATING_VOLUME` right now, not just slow-to-report: its `VolumeStatus` shows `State:109` (`CREATING_VOLUME`) with download `Progress:100` (fully downloaded, `CurrentSize==TotalSize`) but zero unpack progress — `zedagent` is still logging `FileLocation is empty`/`ActiveFileLocation is empty` for this volume every ~10s with no completion ever recorded, and the device only just spun up a containerd-shim for this app's namespace in `eve-user-apps` moments before I checked (a `ctr -n eve-user-apps tasks/snapshots ls` run seconds earlier showed nothing at all). The device entered `CREATING_VOLUME` at 06:56:16Z and the test's 5-minute timeout fired at 07:01:00Z, i.e. the unpack has now been stalled for ~7 minutes total. The guest shows the same oversubscription signature seen throughout this run: `nproc` reports only `1` despite `/proc/cpuinfo` listing 4 configured vCPUs, with `vmstat` showing a process briefly blocked on I/O (`wa`≈20%).

This shares the exact same root cause as the two earlier failures already recorded in `live-investigation.md` for this run (`TestMoveAppBetweenNIs`'s `ping1` and `TestLimitedIPSpace`'s `app1`): a containerd image-unpack stall under host/guest CPU-I/O contention during `CREATING_VOLUME`, not a true hang or product bug — all three happened back-to-back on the same `edge-dev` device within this single suite run. It is also a long-standing, heavily recurring issue specifically for `TestFlowLog` per `live-ledger.md`, with this identical `CREATING_VOLUME`-timeout/`FileLocation is empty` signature appearing in nearly every nightly run checked going back to at least 2026-11-20 (run #30), including runs #35, #55, and #76.

No PR diff was supplied for this investigation, so no relatedness judgment applies.
#### TestPortForwarding

##### Failure

```
timed out after 5m0.000283389s (excluding download) waiting for app "1ad24445-c812-4fad-902b-52a5ccfcc4d4" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms `app1` (`1ad24445-...`) is genuinely stuck in `CREATING_VOLUME`, not just slow to report: its `VolumeStatus` for `05f13733-f084-4f6a-ab74-e7771b5d8d6d#0` shows `Progress:100` (download fully complete) but `FileLocation:""` and `SubState:2`, meaning the containerd image unpack never finished. `ctr -n eve-user-apps snapshots ls` shows three concurrent `extract-*` snapshots still `Active` on the same base layer (`sha256:6078cde5...`), consistent with multiple apps' volumes unpacking the same shared image (`sha256:333e5cba9272...`) simultaneously and starving each other. The guest exhibits the identical oversubscription signature seen throughout this run: `nproc` reports `1` despite 4 configured vCPUs, load average ~5.15, and `vmstat` shows a process perpetually blocked on I/O (`wa`≈23-25%). `evetest broker status` shows the host (`farfalle`) currently at 54% RAM assigned across 7/10 VMs with 1.9 GiB swap still in use — lighter than during the earlier failures this run but still showing swap pressure, consistent with residual contention from the concurrent VM/test load.

This shares the exact same root cause as every other failure already recorded in `live-investigation.md` for this run (`TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, `TestFlowLog`): concurrent containerd image-unpack operations stalling under device/host CPU-I/O contention during `CREATING_VOLUME`, not a true hang or product bug. It is also a known, long-recurring issue specifically for `TestPortForwarding` per `live-ledger.md`, which shows this exact `CREATING_VOLUME` timeout signature for this test going back to at least the 2026-11-20 nightly (run #30), recurring in multiple runs since — an established infrastructure/environment contention issue, not a regression from recent code changes.

## [2026-11-30 -- 0.0.0-13.4-stable-b96891fd (run #81)](https://github.com/lf-edge/eve/actions/runs/46356708431)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/81/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"ZGN8TL0N" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796022138 nanos:992609748}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd9"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd12"} storageList:{device:"nbd10"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/hostfs" total:266} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/certs"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd5"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/" total:3908} storageList:{device:"nbd8"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd6"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd15"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd11"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd14"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/netdump"} bootTime:{seconds:1796021983} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-b96891fd-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"a5e7bb3a-cca1-45e2-8096-033a3fbac7ad" lastRebootReason:"NORMAL: First boot of device - at 2026-11-30T07:00:09.576177714Z" lastRebootTime:{seconds:1796022009 nanos:576177714} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796022097 nanos:17228418} lastSucceeded:{seconds:1796022138 nanos:992657616} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796022138 nanos:992609748}} usage:PhyIoUsageMgmtAndApps networkUUID:"4bed82ed-7165-44b5-9813-7a3f78c79592" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796022081 nanos:938565987} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x17Qxp\x8f\xcf Ҭ,\xb0hY-K\x07~\xaa\xbe\xa1\x13\xad\xf3\xc5K \xfbV;]\x93\xfd" sha_tls_root_ca:"\x17Qxp\x8f\xcf Ҭ,\xb0hY-K\x07~\xaa\xbe\xa1\x13\xad\xf3\xc5K \xfbV;]\x93\xfd"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

Root cause confirmed with live evidence, matching the known recurring issue documented in the ledger.

**Root cause:** `checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 07:01:38.665 (boot+115s) and immediately hit `getMacAddr: Can't find ifname eth1` (`domainmgr.go:3478`), leaving `ethernet1`'s MAC/`ioAddressList` permanently blank since domainmgr never retries this one-shot lookup. Live `dmesg` on the device confirms why: the kernel renamed `eth1 → keth1` at boot+27.4s (NIM reconfiguring it for passthrough) and only renamed it back `keth1 → eth1` at boot+114.9s — so the scan at boot+115s landed right at/just past the trailing edge of that ~87s rename window, the same timing race as before. This is the identical, already-diagnosed `domainmgr`/kernel-interface-rename race for `TestNetworkAdapterPassthrough` documented in the ledger, recurring in essentially every nightly run since 2026-11-20 (run #30), including the immediately preceding night (2026-11-29, run #76) with byte-for-byte the same symptom. This is the only test that failed so far in this run, so there's nothing else in this run to share the root cause with. No PR diff was supplied for this investigation, so no relatedness judgment applies — this is a long-standing, known/unfixed product race, not a new regression.

### TestAppRoutingSuite: failure analysis

#### TestPropagatedRoutes

##### Failure

```
timed out after 5m0.000228427s (excluding download) waiting for app "bfa6b1f2-adc6-4c57-a4c4-7863fb4ae874" (multi-ni-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

I have enough evidence to conclude. This is the same well-documented recurring class.

**Root cause:** `multi-ni-app` entered `CREATING_VOLUME` and never progressed before the test's fixed 5-minute budget expired. Live diagnostics show the exact signature of this run's known oversubscription bug: `evetest eve ssh` shows `nproc=1` on the guest despite the device being provisioned for 4 vCPUs, `vmstat` shows a process continuously blocked on I/O (`b` 1–2, `wa` 22–30%), and `evetest broker status` corroborates the host-level cause — `farfalle` is running 13 VMs assigned 64.0 GiB (102% of host RAM) with 3.2 GiB swap in use, i.e. significant CPU/memory oversubscription. `/persist` on the device is nearly empty (122.6 MiB used), consistent with the container-image unpack still being stalled/slow rather than failed outright. There is no other failure in this run to share a root cause with (gotest.json shows only this one failure).

This is a **known, heavily recurring issue** — the ledger contains 124 occurrences of `CREATING_VOLUME` timeouts going back to at least 2026-11-20 (run #30), hitting dozens of different tests/suites across nearly every nightly run since, including this same `TestAppRoutingSuite` (e.g. `TestApplicationGateway` on 2026-11-24/run #50 with an identical `nproc=1`/`vmstat` signature). This exact test (`TestPropagatedRoutes`/`multi-ni-app`) doesn't appear by name in the ledger before, but it is simply the latest instance of this well-established infrastructure problem (host CPU/memory oversubscription causing container-image unpacks to exceed the fixed 5-minute `CREATING_VOLUME`→`RUNNING` timeout), not a new product bug.
#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 49.441s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"6480da02-a2de-4591-95f8-97e7f09abd34" networkVersion:"1" instType:2 displayname:"multi-port-ni" activated:true CurrentUplinkIntf:"eth0" ports:"eth0" ports:"eth1" ports:"eth2" ports:"eth3" bridgeNum:1 bridgeName:"bn1" bridgeIPAddr:"10.50.0.1" ipAssignments:{macAddress:"00:16:3e:06:00:01" ipAddress:"10.50.0.1"} networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port" timestamp:{seconds:1796023769 nanos:28049084} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500
```

##### Claude's conclusion

Confirmed: the NI self-healed and is now `ZNETINST_STATE_ONLINE` with both static routes (default route and `10.88.88.0/24`) correctly pinned to `ethernet0`, plus all connected-subnet routes present — exactly what the test was waiting for.

**Root cause:** This is the same transient NI port-relabeling race already documented in this run's `TestLocalNIWithMultiplePorts` earlier investigation and the ledger — `gotest.json` shows the NI going `UNSPECIFIED → ERROR` at 07:30:16.520 (ports still labeled `eth0-3`, static routes unresolved), with the test's `StopIf(niHasError)` immediately aborting the wait at 07:30:16.526, but the NI then transitioned `ERROR → ONLINE` on its own just 23s later at 07:30:39.028. Live `evetest eve ni-info multi-port-ni` right now confirms the NI is fully healthy: ports relabeled to `ethernet0-3`, state `ZNETINST_STATE_ONLINE`, both static routes (`internet`→default route, `httpserver`→`10.88.88.0/24`) pinned to `ethernet0`, and all connected subnet routes present.

This is the identical known/recurring issue flagged in `live-investigation.md` for this same test earlier in this run (and in the ledger going back to at least 2026-11-21, run #35, recurring again 2026-11-24, run #50): `TestLocalNIWithMultiplePorts` uses `.StopIf(niHasError)`, which fails fast on the harmless, self-healing zedrouter/NIM port-selection race rather than tolerating it the way `netinst_test.go`'s analogous checks deliberately do. This looks like a test-harness bug (overly strict fail-fast), not a product regression, and is not a new occurrence but a repeat of a known flaky pattern.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

**Root cause:** This is the identical `WatchDeviceInfo` subscribe-after-send race documented in the ledger — and it reproduces with near-identical timing. Live `evetest eve info -t` shows `edge-dev`'s `ZInfoDevice` already reached the exact target end state the test waits for (all four ports' DNS sets matching expectations, eth0–eth2 error-free, eth3 showing the expected "no DNS server available" error, DPC healthy) with `lastSucceeded` timestamped `07:19:16Z` — 2 seconds *before* the `config-applied` checkpoint logs at `07:19:18Z`. `dns_test.go:218` (`device.ApplyConfig(..., true, true)`) blocks until that qualifying update is consumed internally, and only afterward does `dns_test.go:233` call `device.WatchDeviceInfo()`, which per the subscription's semantics only delivers messages published *after* the watch starts. Since `timer.port.testinterval`'s floor is 5 minutes and the DPC was already healthy, nothing changed and no further `ZInfoDevice` was ever published within the 420s (`phase1Timeout`) budget, so `Eventually(devUpdates, …).Should(Receive(...))` starved and failed with exactly "ReceiveMatcher's channel *must* receive something" (zero messages received, not a mismatch). This is the only failure in this run so far, so there's nothing else here to share a cause with, and it's a **known, recurring issue**: identical in mechanism and timing to the `TestDNSFunctionality` failure first documented in run #35 (2026-11-21) and seen again later in this same ledger — a latent test-harness ordering bug in `dns_test.go` (subscribe starts after the qualifying info is already gone), not a product/infra regression. No PR diff was provided for this investigation.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNI

##### Failure

```
timed out after 5m0.000177936s (excluding download) waiting for app "f60388d3-2a1f-45df-ac65-2fd98532c070" (container-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms `container-app`'s volume is still stuck mid-unpack right now: `ctr -n eve-user-apps snapshots ls` shows an `extract-657075998-...` snapshot still in `Active` (uncommitted) state, with a matching GC lease created at 07:11:31Z — the same second `volumemgr` logged `UnpackClientImage` for this image — and it still hadn't committed by my check at 07:15:51, ~4.5 minutes later, well past the app's 5-minute RUNNING deadline. The guest shows the classic oversubscription signature seen throughout this run and prior nights: `nproc=1` despite the device being configured for 4 vCPUs, load average 3.49, and `vmstat` stuck with `b=1`/`wa`≈23-25% (blocked on I/O). `evetest broker status` corroborates environmental contention: host `farfalle` is running 13/16 VMs at 102% of host RAM assigned with 3.3 GiB swap in use.

This is a known, heavily recurring issue per `live-ledger.md`: the identical `TestLocalNI`/`container-app` CREATING_VOLUME-timeout signature (slow/crawling containerd unpack under host CPU/IO oversubscription, not a true hang) has recurred in this run's own suite history and in nightly runs going back to at least 2026-11-20 (run #30), hitting `TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, `TestFlowLog`, and many other suites repeatedly. This is an infrastructure/environment contention issue, not a product regression. No PR diff was supplied for this run, so no relatedness judgment applies.
#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.000995262s (excluding download) waiting for app "197212c0-1e3b-4f40-8f02-3a88efb4257d" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Corroborates: host `farfalle` running 13/16 VMs at 102% of host RAM assigned, 3.2 GiB swap in use — the same oversubscription condition seen in the earlier failure this run and throughout the ledger.

**Root cause:** `ping1`'s volume unpack (containerd `UnpackClientImage`, started 07:22:32Z) is still stuck mid-extract live right now — `ctr -n eve-user-apps snapshots ls` shows three concurrent `extract-*` snapshots still `Active`/uncommitted (for `pong`, `ping1`, `ping2`, all sharing the same base image, all started within the same second at 07:22:31-32Z), with matching GC leases from that same timestamp, ~5 minutes past the app's RUNNING deadline. The guest shows the same oversubscription signature as the earlier failure in this run: `nproc=1` despite 4 configured vCPUs, and `vmstat` with a process blocked on I/O (`wa` 11-25%). `evetest broker status` confirms host `farfalle` is running 13/16 VMs at 102% of assigned host RAM with 3.2 GiB swap in use. This is the exact same root cause as the earlier `container-app`/`TestLocalNI` failure already investigated in this run (recorded in `live-investigation.md`) — a containerd unpack stalling under host CPU/IO contention, here made worse by three apps unpacking the same image concurrently. It is also a known, heavily recurring issue per `live-ledger.md`, hitting `TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, `TestFlowLog`, `TestDNSFunctionality`/`dns-test-app`, and others going back to at least 2026-11-20 (run #30) — an infrastructure/environment contention issue, not a product regression. No PR diff was supplied for this run, so no relatedness judgment applies.
#### TestFlowLog

##### Failure

```
timed out after 5m0.000214761s (excluding download) waiting for app "4c9b9e3d-4de4-419f-a6fe-73ae29a460ef" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Host `farfalle` is at 96% of RAM assigned to running VMs with 3.1 GiB swap in use and load 5.5+ on a 40-CPU host — consistent with the contention signature, though the guest itself only reports `nproc=1` against its configured 4 vCPUs (visible on the device, not the host), load average 3.51 and `vmstat` showing a process blocked on I/O (`wa`≈19-28%), matching every prior occurrence exactly.

**Root cause:** `flowlog-test-app`'s volume unpack (`UnpackClientImage` fired at 07:51:25.048, content tree `283ac1aa-...`) is still stuck live right now — `ctr -n eve-user-apps snapshots ls` shows the corresponding `extract-193424516-Msod` containerd snapshot still `Active`/uncommitted, with `zedagent` still logging `FileLocation is empty` every ~10s through my live check with no completion ever logged, ~5 minutes past the app's RUNNING deadline. The guest shows the classic oversubscription signature: `nproc=1` despite 4 configured vCPUs, load average 3.51, and `vmstat` showing a process perpetually blocked on I/O (`b=1`, `wa`≈19-28%). This is the same root cause already recorded twice earlier in this run (`container-app`/`TestLocalNI` and `ping1`/`TestMoveAppBetweenNIs` in `live-investigation.md`) — a containerd unpack stalling under host CPU/IO contention, not a true hang. It's also a long-standing, heavily recurring issue specifically for `TestFlowLog` per `live-ledger.md`: this exact `CREATING_VOLUME`-timeout signature for this test has appeared in essentially every nightly run checked going back to at least 2026-11-20 (run #30), including runs #35, #55, and last night's run #76 — an established infrastructure/environment contention issue, not a product regression.
#### TestPortForwarding

##### Failure

```
timed out after 5m0.000848687s (excluding download) waiting for app "60819ff7-4ebf-4c87-ac1f-27f54c1f4aff" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms app1's volume is still mid-unpack right now: `ctr -n eve-user-apps snapshots ls` shows three `extract-*` snapshots (for app1/app2/app3, all sharing base image `sha256:6078cde5...`) still `Active`/uncommitted, with matching GC leases created at 08:21:37–38Z — the same second `zedbox` logged three concurrent `UnpackClientImage` calls for this test's three apps. `app-info` for app1 (`60819ff7-...`) is still stuck at `CREATING_VOLUME`, ~5 minutes past that timestamp. The guest shows the classic oversubscription signature seen throughout this run: `nproc=1` despite the device being configured for 4 vCPUs, load average 5.48, and `vmstat` showing a process perpetually blocked on I/O (`wa`≈24–29%) — identical to every prior failure in this run. (Host `farfalle` itself is not heavily loaded this time — 7/10 VMs, 54% RAM assigned, load 2.5–4 on 40 CPUs — so the bottleneck is the guest VM's own limited effective CPU, not broker-wide contention.)

This shares the exact same root cause as every earlier failure recorded in `live-investigation.md` this run (`TestLocalNI`, `TestMoveAppBetweenNIs`, `TestFlowLog`) — concurrent containerd image unpacks stalling under CPU/IO contention inside the device VM, not a true hang or product bug. It's also a known, heavily recurring issue per `live-ledger.md`: `TestPortForwarding` specifically has failed with this identical `CREATING_VOLUME` timeout signature going back to at least the 2026-11-20 nightly (run #30), recurring in multiple runs since.
#### TestLocalNIUplinkFlap

##### Failure

```

guest's own `ip addr` must agree with EVE's published IP
Expected
    <string>: 
to equal
    <string>: 10.1.0.100
```

##### Claude's conclusion

###### Root cause

This is a new failure signature — not in `live-ledger.md` at all, and mechanically unrelated to the `CREATING_VOLUME`/containerd-unpack-stall class documented for the earlier failures in this run's `live-investigation.md` (that class never applies here: the app reached `RUNNING` normally at 08:33:08, well within budget).

Live evidence shows the DHCP handshake itself was fast and clean: `dnsmasq-dhcp` logs a complete DISCOVER→OFFER→REQUEST→ACK exchange for `uplink-flap-app` (MAC `5e:91:cb:...`) entirely within 08:33:31.532–.667, and `zedrouter` picked up the new lease (`10.1.0.100`) from the same event at 08:33:31.667. `evetest broker status` right now shows the host (`farfalle`) lightly loaded (1% CPU, load <2.4, 54% RAM, only this one client session) — the opposite of the oversubscription signature seen throughout the rest of the ledger — so a stalled/starved guest VM is an unlikely explanation this time. The `iptables` NAT table confirms the port-forward rule (2222→10.1.0.100:22) was already correct and had matched real inbound packets, and the host's neighbor table still shows a resolved ARP entry for `10.1.0.100`, meaning the guest genuinely owned that address by the time SSH succeeded.

The test's own log timeline shows SSH only became reachable and the harness only observed the address via EVE's *published* `ZInfoApp` (which lags the actual DHCP transaction by ~9s due to zedagent's periodic info-publish cadence) at 08:33:40 — the same second the test immediately ran its one-shot, non-retried `guestIP()` check (`uplink_flap_test.go:367`, a plain `t.Expect`, not `Eventually`) and got an empty result. The most likely explanation is a narrow race between that single unretried guest-side check and the guest's own `dhcpcd` still finishing binding the address at the OS level (e.g. a brief post-ACK conflict/ARP-probe delay), even though the DHCP server-side exchange and EVE's own NAT/ARP state were already fully settled by then. I could not fully confirm this by directly re-querying the guest's live `ip addr` (raw SSH to the app's SDN-emulated address required interactive approval unavailable in this turn), so treat this as the leading candidate rather than a certainty. No PR diff was supplied for this investigation.

### TestStorageSuite: failure analysis

#### TestExtraDiskAttach

##### Failure

```
timed out after 5m0.001724736s (excluding download) waiting for app "749f330f-6abe-49c5-ac13-651310165fa1" (disk-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `disk-app`'s volume entered `CREATING_VOLUME` when `volumemgr`/`zedbox` began `UnpackClientImage` for `evetest-ubuntu-ctr@sha256:333e5cba...` at 07:09:54, and even now (6+ minutes later, well past the 5-minute test deadline at 07:14:24) it has made **zero** measurable progress: `ctr -n eve-user-apps images/content/snapshot list` all return empty — not even a partial `extract-*` snapshot exists — and `/persist` is still only 124.8M used. Live `vmstat`/`nproc` on `edge-dev` show the guest effectively starved: `nproc` reports only 1 usable CPU against the device's configured 4 vCPUs, with a process perpetually blocked on I/O (`b=1-2`, `wa`≈23-26%, load average 2.2-2.7 against that single visible CPU). `evetest broker status` corroborates: host `farfalle` is running 13/16 VMs at **102% of host RAM assigned** with 3.3 GiB swap in use — the same oversubscription signature documented repeatedly in the ledger.

This is not a new failure mode — it's the ledger's long-running, heavily recurring "`CREATING_VOLUME`/containerd-unpack-stall-under-host-CPU-oversubscription" class, which has hit dozens of different tests in essentially every nightly run since at least 2026-11-20 (run #30). The zero-snapshot-progress symptom specifically (rather than the more common partial-unpack pattern) was also seen once before, in run #76 (2026-11-29) for `TestSwitchNetInstanceACLsWithFlowLog`, indicating a particularly severe starvation episode. This is the first time it's specifically been recorded hitting `TestExtraDiskAttach`/`disk-app`, but it is the same known infrastructure/environment issue, not a product regression — no other test failed earlier in this run to compare against.

## [2026-11-29 -- 0.0.0-13.4-stable-b96891fd (run #76)](https://github.com/lf-edge/eve/actions/runs/46227191864)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/76/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"VB7F9JD5" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1795935227 nanos:674753141}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd3"} storageList:{device:"vda" total:65536} storageList:{device:"nbd1"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd15"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd14"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd4"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd2"} storageList:{device:"nbd6"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"nbd12"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"nbd8"} storageList:{mountPath:"/hostfs" total:266} storageList:{mountPath:"/" total:3908} bootTime:{seconds:1795935073} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-b96891fd-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"1505ebd6-746c-4fb4-94ee-82871f0bba00" lastRebootReason:"NORMAL: First boot of device - at 2026-11-29T06:51:38.434920499Z" lastRebootTime:{seconds:1795935098 nanos:434920499} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1795935186 nanos:739049681} lastSucceeded:{seconds:1795935227 nanos:674790285} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1795935227 nanos:674753141}} usage:PhyIoUsageMgmtAndApps networkUUID:"9fbf3448-9d33-4aa9-ad97-b5e9203690ac" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795935170 nanos:926974744} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"I\xb0\xa6K)\xbe\x8f\x94\xa9\xbe\xc1\xa5DN\xae\xf10!\xab\x0cD\xdb؛u\x90\xcbh\x10\xdf\x16\xef" sha_tls_root_ca:"I\xb0\xa6K)\xbe\x8f\x94\xa9\xbe\xc1\xa5DN\xae\xf10!\xab\x0cD\xdb؛u\x90\xcbh\x10\xdf\x16\xef"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

Confirmed: live logs show `checkAndFillIoBundle(1 eth1 ethernet1)` ran at 06:53:07.986 — well inside the boot+27.2s→boot+114.5s window (boot was 06:51:38) during which the kernel had renamed `eth1`→`keth1` and not yet renamed it back (per `dmesg`: renamed to `keth1` at [27.228877], renamed back to `eth1` only at [114.465485]) — hitting `Can't find ifname eth1` → `found macaddr` (blank), exactly as seen in the current live `evetest eve info` output where `ethernet1`'s `assignableAdapters` entry still has no `ioAddressList`/MAC. This one-shot lookup is never retried, so the adapter stays MAC-less for the rest of the run, which is why the test times out waiting for it.

This is the identical root cause already investigated above for this exact test/suite; checking the ledger history, this same `domainmgr`/kernel-interface-rename race for `TestNetworkAdapterPassthrough` has recurred repeatedly — runs #30 (2026-11-20), #40 (2026-11-22), #45 (2026-11-23), and #60 (2026-11-26), all with the identical symptom (`ethernet1` left without an `ioAddressList`/MAC because the one-shot `checkAndFillIoBundle` scan landed inside the transient `eth1→keth1→eth1` rename window). It is a long-standing, known, recurring issue dating back to at least 2026-11-20, not a new regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```
timed out after 5m0.000736155s (excluding download) waiting for app "cfb10af1-f654-413b-857c-98e26e55e592" (dns-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed — this matches the exact recurring signature. I have enough evidence now.

**Root cause:** `dns-test-app`'s volume entered `CREATING_VOLUME` at 06:09:12 and the test's fixed 5-minute budget expired at 06:13:50 while still in that state; live checks right after show `nproc=1` on `edge-dev` (device is provisioned for 4 vCPUs) and `vmstat` with a process stuck on I/O (`b` 1–4, `wa` up to 22%). `evetest broker status` corroborates: host `farfalle` is running 13/16 VMs at 102% of host RAM assigned with 1.9 GiB swap in use — the same CPU/IO-oversubscription condition documented throughout `live-ledger.md`. Live `app-info` on the device shows the app actually continued past `CREATING_VOLUME`→`INSTALLED`→`RUNNING` and got its IP (10.11.12.2) by 06:14:11, i.e. the volume-unpack just finished a bit after the fixed 5-minute timeout fired, not a true deadlock — consistent with a slow-under-contention unpack rather than a stuck one. This is the only failure recorded so far in this run, so there's nothing else in this same run to share a root cause with. It is a **known, heavily recurring issue** per the ledger: this exact `CREATING_VOLUME`/unpack-stall-under-host-oversubscription class has hit dozens of tests across essentially every nightly run since at least 2026-11-20 (run #30) — though this is the first time it's specifically hit `dns-test-app`/`TestDNSFunctionality` (prior `TestDNSFunctionality` failures in the ledger were a different mechanism, a `WatchDeviceInfo` subscribe-after-send race). This is an infrastructure/environment issue, not a product regression.
#### TestPortFailover

##### Failure

```
timed out after 5m0.000465791s (excluding download) waiting for app "96f6874a-671f-47e3-b170-053cb7c0a940" (failover-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `failover-app`'s volume (containerd image `evetest-ubuntu-ctr`) began unpacking at 06:25:48 (`UnpackClientImage: ... sha256:333e5cba...`) and never logged completion through the 5-minute budget and beyond — at my live check (06:29) it's still stuck in `CREATING_VOLUME`. Live diagnostics on `edge-dev` show the same signature as the earlier `TestDNSFunctionality` failure in this same run: `nproc=1` despite the device being provisioned for 4 vCPUs, `vmstat` showing a process permanently blocked on I/O (`b=1`, `wa` 19-29%), and the device's own `/proc/loadavg` reading 3.59 against that single visible CPU. `evetest broker status` shows the host `farfalle` currently less oversubscribed than during the prior failure (9/12 VMs, 70% of RAM assigned) but still with 2.0 GiB swap in use, consistent with transient CPU-share throttling of this VM rather than a true product deadlock.

This shares the same root cause as the earlier `TestDNSFunctionality` failure already recorded in `live-investigation.md` for this run — both are the containerd-unpack-stall-under-CPU-oversubscription class. Per `live-ledger.md`, this exact `CREATING_VOLUME`/unpack-stall signature is a long-running, heavily recurring issue (109 prior mentions, hitting dozens of tests nightly since at least 2026-11-20 run #30), though this is the first time it's specifically been recorded against `TestPortFailover`/`failover-app`. This looks like infrastructure/environment contention, not a product regression.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```
timed out after 5m0.002462088s (excluding download) waiting for app "0510fa5d-23ed-4a73-86d7-6a5da5706d97" (mgmt-gw-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `mgmt-gw-app`'s volume entered `CREATING_VOLUME` once `UnpackClientImage` started at 06:56:16 for `evetest-ubuntu-ctr@sha256:333e5cba...` (same base image as the earlier `TestPortFailover` failure), and never finished within the 5-minute budget (device timed out ~07:01). Live inspection confirms it's still mid-unpack: `ctr -n eve-user-apps snapshot list` shows the app's snapshot `0510fa5d-...1.1` as `Active` (uncommitted), and its containerd-shim only spawned at 07:00 — roughly 4 minutes after the unpack was logged as started. `edge-dev` shows the identical oversubscription signature as the prior two failures in this run: `nproc=1` despite being provisioned for 4 vCPUs, and `vmstat`/`loadavg` around 3.5-3.7 with intermittent `wa` 10-25%. `evetest broker status` corroborates: host `farfalle` is running 13/16 VMs at 102% of host RAM assigned with 2.0 GiB swap in use.

This shares the same root cause as both earlier failures already recorded in `live-investigation.md` for this run (`TestDNSFunctionality`/`dns-test-app` and `TestPortFailover`/`failover-app`) — all three are the same containerd-unpack-stall-under-CPU/host-oversubscription class. Per `live-ledger.md`, this exact `CREATING_VOLUME`/unpack-stall signature is a long-running, heavily recurring issue (100+ prior mentions across nightly runs since at least 2026-11-20, run #30), now extending to `TestMgmtTrafficRoutedViaApp`/`mgmt-gw-app` for the first time. This is infrastructure/environment contention, not a product regression.
#### TestVLANSubinterfaces

##### Failure

```
timed out after 5m0.000180756s (excluding download) waiting for app "f6a04ea5-e5d6-4746-a9d2-7debc10b6c34" (vlan20-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `vlan20-app`'s volume (`5e4401d4-...`, containerd image `evetest-ubuntu-ctr@sha256:333e5cba...`) entered `CreateVolume` at 07:10:32, and has still produced no extracted volume on disk at my live check 07:16 (`/persist/vault/volumes/` is empty, no containerd snapshot/unpack process running) — the extraction worker simply never got scheduled to make progress before the 5-minute budget expired at ~07:13:50. Live diagnostics on `edge-dev` show the identical signature documented for all three earlier failures in this same run: guest `nproc=1` despite the device being provisioned for 4 vCPUs, `vmstat` showing a process blocked on I/O (`b=1`, `wa` 24-29%) and `/proc/loadavg` at 4.9-7 against that single visible CPU; `zedbox`/pillar is parked in `futex_wait_queue`, consistent with CPU starvation rather than a hung/crashed process. `evetest broker status` shows host `farfalle` currently at 9/12 VMs, 70% of RAM assigned, 2.0 GiB swap in use, and load 5.6-7.1 across 40 CPUs — milder than the ~102%/13-16-VM oversubscription seen earlier in the run but still consistent with contention.

This shares the same root cause as all three earlier failures already recorded in `live-investigation.md` for this run (`TestDNSFunctionality`, `TestPortFailover`, `TestMgmtTrafficRoutedViaApp`) — all four are the same containerd-unpack-stall-under-CPU/host-oversubscription class. Per `live-ledger.md`, this is a long-running, heavily recurring issue (100+ prior mentions across nightly runs since at least 2026-11-20, run #30), now extending for the first time to `TestVLANSubinterfaces`/`vlan20-app`. This is infrastructure/environment contention, not a product regression.

### TestPcibackErrorSuite: failure analysis

#### TestReportWarningsOnly

##### Failure

```

Timed out after 180.001s.
Expected to satisfy: both mismatched ports are kept in host and reported as warnings only
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-10.1" serialNumber:"F61ECOCH" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.0.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1795934115 nanos:440819259}} localName:"eth0" proxy:{}} network:{devName:"ethernet1" dns:{} uplink:true networkErr:{description:"link not found for interface enpMockEth1" timestamp:{seconds:1795934115 nanos:441033249} severity:SEVERITY_ERROR} localName:"enpMockEth1" proxy:{}} network:{devName:"ethernet2" dns:{} uplink:true networkErr:{description:"link not found for interface enpMockEth2" timestamp:{seconds:1795934115 nanos:441356508} severity:SEVERITY_ERROR} localName:"enpMockEth2" proxy:{}} network:{macAddr:"d6:42:ef:26:d8:c8" devName:"ethernet3" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1795934115 nanos:441381908}} localName:"eth3" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByBaseOS:true ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.35.0.25:53" DNSservers:"10.35.4.25:53"} storageList:{device:"nbd2"} storageList:{device:"nbd14"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"vda" total:65536} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd10"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/clear"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/hostfs" total:266} storageList:{device:"nbd9"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd15"} storageList:{device:"nbd4"} storageList:{device:"nbd11"} storageList:{mountPath:"/" total:3908} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/newlog"} storageList:{device:"nbd3"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd8"} bootTime:{seconds:1795933958} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-b96891fd-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"e8a2ca27-7df9-46ef-a5f5-85f3be3cbbde" lastRebootReason:"NORMAL: First boot of device - at 2026-11-29T06:33:21.119813808Z" lastRebootTime:{seconds:1795934001 nanos:119813808} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1795934091 nanos:829097614} lastSucceeded:{seconds:1795934115 nanos:441582932} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.30.0.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.0.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1795934115 nanos:440819259}} usage:PhyIoUsageMgmtAndApps networkUUID:"fc8ae7f3-fddd-4a6c-8c4e-98e9f1fb6dbe" mtu:1500} ports:{ifname:"enpMockEth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"<nil>" proxy:{} dns:{} err:{description:"link not found for interface enpMockEth1" timestamp:{seconds:1795934115 nanos:441033249} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"34cc136e-027d-4bce-8b84-2054a2c3a025" cost:10} ports:{ifname:"enpMockEth2" name:"ethernet2" isMgmt:true dhcpType:4 subnet:"<nil>" proxy:{} dns:{} err:{description:"link not found for interface enpMockEth2" timestamp:{seconds:1795934115 nanos:441356508} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"98f24887-eb88-42dd-9ac1-bdd145f8fbc6" cost:20} ports:{ifname:"eth3" name:"ethernet3" isMgmt:true dhcpType:4 subnet:"172.30.3.0/24" domainname:"test." proxy:{} macAddr:"d6:42:ef:26:d8:c8" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1795934115 nanos:441381908}} usage:PhyIoUsageMgmtAndApps networkUUID:"b83005dd-6854-4421-b856-e5f00ce813df" cost:30 mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795934067 nanos:387285541} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"t\x9b\x13\xa16t\x93\xf4ҫ(\xae\xac_\xb0VF\xb8`\x10Q$#>B\x87H\xd2\xe6\xa3Qd" sha_tls_root_ca:"t\x9b\x13\xa16t\x93\xf4ҫ(\xae\xac_\xb0VF\xb8`\x10Q$#>B\x87H\xd2\xe6\xa3Qd"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

I have enough evidence. This is a confirmed repeat of a previously-diagnosed bug.

**Root cause:** `TestReportWarningsOnly` times out because domainmgr never emits the expected `SEVERITY_WARNING` for the `ethernet1`/`ethernet2` mismatched ports. Live `AssignableAdapters` state on `edge-dev` shows `KeepInHost:true` correctly set for both (the actual port-keeping logic works), but `Error.TimeOfError` is the zero value on both bundles — no warning was ever recorded (confirmed: `evetest eve logs` for domainmgr shows zero lines matching "ifname mismatch"). The cause is in `pkg/pillar/cmd/domainmgr/domainmgr.go` (~line 3252-3265): the "model ifname doesn't match kernel" warning only fires when `types.IsPort(dns, ib.Ifname, "")` (name-only) returns false, but live `/run/nim/DeviceNetworkStatus/global.json` shows NIM echoes back the bogus *configured* name verbatim as `IfName` (`enpMockEth1`/`enpMockEth2`, with `LastError:"link not found for interface enpMockEthN"`) rather than falling back to the real kernel name (`eth1`/`eth2`). Since the model's `ib.Ifname` is also `enpMockEth1`/`enpMockEth2`, the name-only check trivially matches, so domainmgr concludes "no mismatch" and silently skips the warning — the newer PCI-address matching added in commit `5677073ca` ("domainmgr: keep in-use ports out of pciback", merged 2026-07-16, well before current HEAD) correctly keeps the ports in host via PCI matching, but doesn't help surface the warning because both sides already echo the same wrong ifname.

This is a **known, previously-diagnosed issue**, not new: the identical test (`TestPcibackErrorSuite/TestReportWarningsOnly`) failed with the exact same `Timed out after 180.001s` signature and identical root cause on 2026-11-24, as recorded in `live-ledger.md`. It has recurred unfixed since then. No PR diff was supplied for this investigation, so no relatedness judgment applies.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000152005s (excluding download) waiting for app "13d781aa-ffc0-49a3-83ed-79000948c2e5" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Both `acl-app-1` and `acl-app-2` (which share the same `evetest-ubuntu-ctr` image) are stuck in `CREATING_VOLUME`. Live `ctr -n eve-user-apps` on `edge-dev` shows **zero** snapshots, images, or tasks — not even the usual partially-extracted `Active` snapshot seen in most past occurrences. Device logs show `volumemgr` started `UnpackClientImage` for both volumes almost back-to-back (07:09:26.906 for acl-app-1, 07:09:27.419 for acl-app-2) and neither ever logged completion, an error, or any further progress — they are still silently hung at my live check (07:15+), ~6 minutes in. This is consistent with severe CPU starvation rather than a slow-but-progressing unpack: live `nproc`/`vmstat` on the device show the guest sees only 1 usable vCPU against its configured 4, with a process perpetually blocked on I/O (`b=1`, `wa`≈24-28%). `evetest broker status` corroborates host-level oversubscription on `farfalle` (86% of host RAM assigned to running VMs, 2.0 GiB swap in use, load 6.3-7.2 across 40 cores). No other test failed earlier in this run (`TestSwitchNI`, `TestAirGapSwitchNI`, and `TestSwitchNetInstanceACLs` all passed beforehand), so this doesn't share a root cause with anything else in this run.

This is a known, recurring issue: this exact test, `TestSwitchNetInstanceACLsWithFlowLog`, failed with the identical `acl-app-1`/`CREATING_VOLUME` timeout signature before on 2026-11-23 (run #45), and the broader class — containerd image-unpack stalls under host/device CPU oversubscription blowing the fixed 5-minute `CREATING_VOLUME`→RUNNING budget — has recurred across nearly every nightly run in the ledger since at least 2026-11-20 (run #30), hitting dozens of different tests. This appears to be an infrastructure/environment issue rather than a product regression, though the complete absence of any containerd snapshot activity (vs. the usual partial-progress pattern) suggests the starvation this time was severe enough to stall the unpack before it even produced its first snapshot.
#### TestSwitchNIWithMultiplePorts

##### Failure

```
timed out after 5m0.000320218s (excluding download) waiting for app "da49b99c-cecd-4269-9bf6-52188d3d8b4c" (container-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

I have enough to write a confident conclusion.

**Root cause:** This is the same `CREATING_VOLUME`-under-oversubscription failure class already seen once in this run (`TestSwitchNetInstanceACLsWithFlowLog`). Live evidence: `volumemgr` started `UnpackClientImage` for `container-app`'s image at 07:25:13 and the app has sat in `CREATING_VOLUME` ever since (confirmed still `CREATING_VOLUME` at my live check, ~07:30); `ctr -n eve-user-apps` shows **zero** snapshots, content, or tasks even now, well past the 5-minute budget. The guest again shows only `nproc=1` against its configured 4 vCPUs, with `vmstat` stuck at `b=1`, `wa`≈23-28%, and `/proc/diskstats` on `vda9` shows writes trickling in at only ~245KB/s — i.e. the unpack is alive but crawling, not fully hung, consistent with CPU/IO starvation rather than a stuck/dead process. `evetest broker status` currently shows a lighter host load than the earlier ACL failure (2% CPU, 7/10 VMs, 54% of host RAM) — this is a snapshot of *now*, not of the 07:25–07:30 failure window, so it doesn't rule out transient contention at that time, and the guest-side `nproc=1` symptom (present in both this and the ACL failure) is the stronger, time-matched corroboration.

This is a known, heavily recurring issue: per the ledger, this exact test (`TestSwitchNIWithMultiplePorts`) failed with this identical `CREATING_VOLUME` container-unpack-stall signature in the 2026-11-27 run #66, and the broader class has recurred across nearly every nightly run since at least 2026-11-20 (run #30). It's an infrastructure/environment issue, not a product regression, and shares its root cause with the earlier failure in this same run.

## [2026-11-28 -- 0.0.0-13.4-stable-b96891fd (run #71)](https://github.com/lf-edge/eve/actions/runs/46110063288)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/71/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```
timed out after 5m0.001073946s (excluding download) waiting for app "ae3cf7d0-ffdd-4b74-9e76-9f62a2ed5a42" (passthrough-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This matches the exact same signature documented repeatedly in the ledger.

**Root cause:** `passthrough-app`'s image layer (`extract-987005580-sicw`) is stuck as an `Active` (uncommitted) containerd snapshot right now — the app entered `CREATING_VOLUME` at 06:49:10 and never progressed past it through the full 5-minute timeout and beyond (still stuck at my live check, 06:52:31+). Live `nproc`/`vmstat` on `edge-dev` show the classic oversubscription signature seen throughout this ledger: the guest reports only `nproc=1` against a device provisioned for 4 vCPUs, and `vmstat` shows a process perpetually blocked on I/O (`b=1-2`, `wa`≈25-26%). The broker (`farfalle`) corroborates: 13/16 VMs running at 102% of host RAM assigned, 1.9 GiB swap in use, host load 8.5-9.1 across 40 CPUs — heavy oversubscription slowing the containerd image unpack past the fixed 5-minute `CREATING_VOLUME→RUNNING` budget. This is the only test in this suite run so far, so there's no earlier same-run failure to share this root cause with. It is a **known, heavily recurring issue** per the ledger: this exact `CREATING_VOLUME`/unpack-stall-under-CPU-oversubscription class has hit dozens of tests across essentially every nightly run since at least 2026-11-20 (run #30), including `TestAppNICsSuite` itself in prior nights — an infrastructure/environment issue, not a product regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Told to stop trying after 17.927s.
Stop waiting for: ni-wan is ONLINE
Network instance is in error state
networkID:"5ef0dd1b-6474-4d0e-ad56-b4d2fdbe0351" networkVersion:"1" instType:1 displayname:"ni-wan" bridgeNum:1 networkErr:{description:"failed to select ports for network instance 5ef0dd1b-6474-4d0e-ad56-b4d2fdbe0351: no port is matching label 'ethernet0'" timestamp:{seconds:1795848396 nanos:259518971} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500
```

##### Claude's conclusion

Confirmed self-healed: `ni-wan` is now `ZNETINST_STATE_ONLINE` with `ethernet0` correctly assigned to eth0.

**Root cause:** This is the same well-known boot-time DPC-promotion race documented repeatedly in the ledger for other tests, now hitting `TestMgmtTrafficRoutedViaApp` for the first time with this particular signature. Device `edge-dev` did its first boot at 06:45:22 and came up on the fallback `lastresort` DPC (bare `eth0`/`eth1`, no logical labels). The real `zedagent` DPC — which maps logical label `ethernet0`→`eth0` — was created at 06:46:23.645 but `nim` didn't start/finish its verification cycle until 06:46:34.977–06:47:04.328 (repeated restarts due to wwan/IP-address-change events). Zedrouter tried to resolve the NI's `ethernet0` port label at 06:46:36.259 and 06:46:44.104, both before the new DPC had been verified and promoted, logging `no port is matching label 'ethernet0'` exactly as seen in the failure. The test's fail-fast wait only budgeted 17.927s and gave up well before the DPC finished promoting at 06:47:04; live `evetest eve ni-info ni-wan` now confirms the NI is fully `ZNETINST_STATE_ONLINE` with `ethernet0` correctly assigned, confirming self-healing, not persistent misconfiguration.

This does not share a root cause with the other failures collected in this run (`TestDNSFunctionality`'s subscribe-after-send race, or the unrelated `bpftrace-compiler` SIGSEGV). Per the ledger, `TestMgmtTrafficRoutedViaApp` has failed twice before (run #35 2026-11-21, and run #66 2026-11-27 last night) but each time with a *different* mechanism (a firewall/DPC-fallback metrics-routing race), so this exact `no port is matching label` NI-error signature is new for this test — however it is simply another instance of the broader, long-standing "lastresort→zedagent DPC promotion racing a fail-fast NI-error wait" class that the ledger has recorded recurring across many suites since at least 2026-11-20 (run #30).
#### TestVLANSubinterfaces

##### Failure

```
timed out after 5m0.000280484s (excluding download) waiting for app "21d72cba-057e-4b0b-8f34-d88300c9d517" (vlan20-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Still stuck in `CREATING_VOLUME` even now, confirming the stall persists live.

**Root cause:** `vlan20-app`'s volume is stuck in `CREATING_VOLUME` well past the 5-minute test timeout, and live inspection on device `edge-dev` shows the classic CPU/IO-oversubscription unpack-stall signature seen throughout this run's ledger: `nproc` reports only 1 usable CPU despite the device being configured for 4 vCPUs, `vmstat` shows a process perpetually blocked on I/O (`b=1-2`, `wa`≈23-29%), and `ctr -n eve-user-apps snapshots ls` shows two `extract-*` snapshots still `Active` (uncommitted) for the app's image layer. The broker (`farfalle`) corroborates environmental contention (9/12 VMs running, 70% of host RAM assigned, 1.9 GiB swap in use, host load 4.66-6.60). This does **not** share a root cause with the earlier `TestMgmtTrafficRoutedViaApp` failure recorded in `live-investigation.md` (a self-healing boot-time DPC-promotion race), which is a different mechanism entirely. `TestVLANSubinterfaces` has appeared once before in the ledger (2026-11-25, run #55), but with a *different* failure mode (a DHCP-offer/SDN-model-switch race on `eth0`), so this specific `CREATING_VOLUME`-under-oversubscription signature is new for this test — it is, however, simply another instance of the broader, heavily recurring unpack-stall class that has hit dozens of tests in essentially every nightly run since at least 2026-11-20 (run #30).

### TestDiagSuite: failure analysis

#### TestDiagOutput

##### Failure

```
timed out after 5m0.000306269s (excluding download) waiting for app "24d773e8-c752-4ab9-a84f-f2817cc37881" (diag-reader) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed: the `extract-*` snapshot is still `Active` (uncommitted) for the diag-reader image layer — exactly the unpack-stall signature. I have enough evidence now.

**Root cause:** `diag-reader`'s volume (`9ebd7ba3-ba11-49ea-9ec3-328d02fc7581`) entered `CREATING_VOLUME` and is still there live — `ctr snapshots ls` shows an `extract-601665617-P_cQ` snapshot still `Active` (uncommitted) for the image layer. Live `nproc`/`vmstat` on `edge-dev` show the classic CPU/IO-oversubscription signature seen repeatedly in this ledger: the guest reports only `nproc=1` against a device configured for 4 vCPUs, and `vmstat` shows a process perpetually blocked on I/O (`b=1`, `wa`≈24-26%). This is corroborated by `evetest broker status`: host `farfalle` is running 13/16 VMs at 102% of host RAM assigned with 1.9 GiB swap in use — the same oversubscription condition that has slowed image unpacks past the fixed 5-minute `CREATING_VOLUME`→`RUNNING` budget throughout this ledger.

This is a **known, recurring issue**: `TestDiagOutput` (same test, same app `diag-reader`) failed with this identical `CREATING_VOLUME` timeout signature back on 2026-11-20 (run #30), where the conclusion then was also CPU-oversubscription-driven slow volume casting (that time it did eventually complete at 7m44s). It also matches the broader, heavily-recurring `CREATING_VOLUME`/unpack-stall-under-host-CPU-oversubscription class that has hit dozens of different tests/suites in nearly every nightly run since at least 2026-11-20 — an infrastructure/environment issue, not a product regression. No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 5m0.001094485s (excluding download) waiting for app "4c57dcb4-9f55-4c40-ac68-63f59347cf6b" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed: four concurrent `extract-*` snapshots are still `Active` (uncommitted) on the device at 05:57:23, well past the 5-minute timeout, with the volumes directory empty — classic concurrent-unpack contention, not a single app. This matches all the live evidence.

**Root cause:** `lps-app`'s root volume is still stuck in `CREATING_VOLUME` (live `AppInstanceStatus` shows `State:109`) well past the 5-minute deadline, with live `ctr snapshots ls` showing four concurrent `extract-*` containerd snapshots still `Active`/uncommitted — multiple container-image unpacks competing for CPU at once. Live `nproc`/`vmstat`/`uptime` on `edge-dev` show the classic oversubscription signature: the guest exposes only `nproc=1` against a device configured for 4 vCPUs, load average 5.65 right after an 8-minute-old boot, and `vmstat` shows a process perpetually blocked on I/O (`b=1`, `wa`≈21-29%). `evetest broker status` corroborates this: the Proxmox host (`farfalle`) is running 13/16 VMs at 102% of host RAM assigned, with 1.9 GiB of swap in use and host load 7.2-8.2.

This is the identical root cause as the 2026-11-21 (run #35) occurrence of this exact test (`TestLPSSuite/TestProfile`), where the ledger records `lps-app`'s unpack taking ~2m32s amid concurrent volume creates and finishing just ~15s past the deadline — the same "slow-but-completing unpack under CPU oversubscription" pattern. It is also part of a much broader, heavily recurring class (concurrent container-image unpacks exceeding the fixed 5-minute `CREATING_VOLUME`→RUNNING timeout under host CPU/IO oversubscription) that has hit dozens of different tests/suites in nearly every nightly run since at least 2026-11-20 — an infrastructure/environment issue, not a product regression. No PR diff was provided for this investigation.
#### TestAppLocalInfo

##### Failure

```
timed out after 5m0.000217275s (excluding download) waiting for app "cf3f9f27-283a-4551-a051-7a2b0df51e7c" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This corroborates: the broker host `farfalle` is at 86% memory assigned, swap in use (1.9 GiB), and load 8.0-8.2 across 40 cores — consistent with the device-level oversubscription signature (guest `nproc=1` vs. configured 4, `wa`≈24-28%) seen in `vmstat`.

###### Root cause

This is the known "slow-but-completing container-image unpack under host CPU/IO oversubscription" pattern already documented twice earlier in this same run (`TestProfile` and an earlier `TestAppLocalInfo` entry in `live-investigation.md`/ledger). Live evidence: `CreateVolume`/`UnpackClientImage` for app1's root volume (`54426fc0-a7db-46b0-b0b4-06ae07e4d5aa`) started at 06:23:50.331, and `/persist/vault/volumes/54426fc0.../rootfs` is now (06:29) fully populated with the app progressing to `BOOTING` at 06:29:28 — a ~5m38s unpack, just past the fixed 5-minute `CREATING_VOLUME`→RUNNING deadline, not a true hang. Live `nproc`/`vmstat` on `edge-dev` show the guest exposing only 1 vCPU against a device configured for 4, with `wa`≈24-28% and a process perpetually blocked on I/O (`b=1`); `evetest broker status` shows the Proxmox host `farfalle` at 86% of host memory assigned to running VMs, 1.9 GiB swap in use, and load 8.0-8.2 across 40 cores, corroborating oversubscription.

This shares the identical root cause as this run's earlier `TestProfile` failure recorded in `live-investigation.md`. Per `live-ledger.md`, this is a known, long-recurring issue dating back to at least the 2026-11-20 nightly (run #30), and this exact test (`TestLPSSuite/TestAppLocalInfo`) has failed with this same signature before, on 2026-11-21 (run #35) — this is at least the third occurrence of this specific test/failure combination.
#### TestDevLocalInfo

##### Failure

```
timed out after 5m0.000234767s (excluding download) waiting for app "af4a6ae7-50a2-46a2-93da-de8465477f7f" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Host `farfalle` is at 102% of host RAM assigned to running VMs (13/16 VMs), 1.9 GiB swap in use, load 11.93/9.44/8.50 across 40 cores — the same oversubscription signature already confirmed for this run's earlier `TestProfile` and `TestAppLocalInfo` failures.

**Root cause:** `app1`'s root volume on `edge-dev` is still stuck in `CREATING_VOLUME` live (`ctr snapshots ls` shows one `Active`/uncommitted unpack snapshot `b0a8bdfb-...`, and `/persist/vault/volumes/` has no populated rootfs yet) well past the 5-minute deadline. The guest again exposes only `nproc=1` against its configured 4 vCPUs, with `vmstat` showing a process perpetually blocked on I/O (`b=1`, `wa`≈23-28%) just 11 minutes after boot, load average 3.65 — classic CPU/IO starvation during container-image unpack caused by host oversubscription, corroborated by the broker (`farfalle` at 102% of host memory assigned to running VMs, swap in use, load 11.93).

This is the identical root cause documented twice already in this same run (`TestProfile` and `TestAppLocalInfo` in `live-investigation.md`), and per `live-ledger.md` this is a known, heavily recurring infrastructure issue (slow/unpack-under-oversubscription causing the fixed 5-minute `CREATING_VOLUME`→RUNNING timeout to trip) affecting many tests across nightly runs since at least 2026-11-20 — not a product regression in this test or EVE itself.

## [2026-11-27 -- 0.0.0-13.4-stable-b96891fd (run #66)](https://github.com/lf-edge/eve/actions/runs/45943140686)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/66/)

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLs

##### Failure

```
timed out after 5m0.001083379s (excluding download) waiting for app "cc0437d4-9cc6-45dd-be87-89cfdbf991fb" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed: this exact test, `TestSwitchNetInstanceACLs`, has failed with this identical CREATING_VOLUME/container-unpack-stall signature before, per the ledger.

**Root cause:** `acl-app-1` (volume `3d6eeb29-d0ba-4de6-b5cc-628c2a69f223`) is stuck in `CREATING_VOLUME` on device `edge-dev` well past the 5-minute test timeout. Live inspection shows the cause is a stalled containerd image unpack under host CPU/IO oversubscription, not a networking/ACL product bug: `ctr -n eve-user-apps snapshots ls` shows two `extract-*` snapshots still `Active` (uncommitted) for the app's image layer, `nproc` inside the guest reports only 1 usable CPU despite the device being configured for 4 vCPUs, and `vmstat` shows a process perpetually blocked on I/O (`b=1`, `wa`≈21–28%). The broker (`farfalle`) is running 12/15 VMs at 124% of host RAM assigned and 1.9 GiB of swap in use, consistent with memory/CPU oversubscription slowing the unpack past the fixed 5-minute budget. This is a known, heavily recurring issue per `live-ledger.md`: this exact test (`TestSwitchNetInstanceACLs`) failed with this identical signature before (e.g. the 2026-11-23 run #45 entry references it), and the same CPU/IO-oversubscription unpack-stall class has recurred across nearly every nightly run since at least 2026-11-20 (run #30), hitting many different suites/apps. No PR diff was provided for this investigation, so no relatedness judgment is needed.
#### TestSwitchNIWithMultiplePorts

##### Failure

```
timed out after 5m0.00022281s (excluding download) waiting for app "fbd785a7-1bfb-40ef-ad51-f5874ba23232" (container-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This failure matches the exact same pattern confirmed heavily throughout this ledger and in the earlier `TestSwitchNetInstanceACLs` failure in this same run.

###### Root cause

`container-app`'s root volume (`a43b692c-100f-4425-94ce-1ba0dc8d996c`) entered `CREATING_VOLUME` at 06:18:24Z when `volumemgr` began `CreateVolume` for the `evetest-ubuntu-ctr` container image; as of my live check (06:23) the content store on `/persist` (124.1M used of 61.7G available) and the containerd `tmpmounts` directory under `io.containerd.content.v1.content` show the image pull/unpack is still in progress and far short of the volume completing. Live `nproc`/`uptime`/`vmstat` on `edge-dev` show the classic oversubscription signature seen repeatedly tonight: the guest exposes only `nproc=1` against a device configured for 4 vCPUs, load average ~3.9-4.6, and `vmstat` shows a process perpetually blocked on I/O (`b=1`, `wa`≈24-28%). The broker (`farfalle`) corroborates environmental contention: 13/16 VMs running at 102% of host RAM assigned, load 8.3, and 1.9 GiB swap in use.

This shares the identical root cause as the `TestSwitchNetInstanceACLs` failure already investigated earlier in this same suite run (recorded in `live-investigation.md`) — host/device CPU-oversubscription stalling a containerd image unpack past the fixed 5-minute `CREATING_VOLUME`→`RUNNING` test timeout. It is also a known, heavily recurring issue per `live-ledger.md`: this exact `CREATING_VOLUME`/unpack-stall-under-CPU-oversubscription class has hit dozens of tests across nearly every nightly run since at least 2026-11-20 (run #30), including multiple occurrences within `TestSwitchNetworkInstanceSuite` itself. This is an infrastructure/environment issue, not a product regression.
#### TestAccessVLANs

##### Failure

```

Told to stop trying after 19.462s.
Stop waiting for: NI is ONLINE
Network instance is in error state
networkID:"33ff36f1-99e1-4853-8716-70a143b6e135" networkVersion:"1" instType:1 displayname:"vlan-switch" bridgeNum:1 networkErr:{description:"failed to select ports for network instance 33ff36f1-99e1-4853-8716-70a143b6e135: no port is matching label 'switch-ports'" timestamp:{seconds:1795760923 nanos:755803930} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500
```

##### Claude's conclusion

**Root cause:** This is a transient, self-healing boot-time DPC-promotion race, not a product bug. Device `edge-dev` did a first boot at 06:26:57, and came up briefly on the fallback `lastresort` DPC (bare eth0/eth1, no `switch-ports` label). The real `zedagent` DPC — which carries `SharedLabels:[switch-ports]` on ethernet1-3 — was only inserted at 06:28:42.211 and its verification ("DPC verify: Started testing DPC") began at 06:28:43.371, but zedrouter had already applied the `vlan-switch` NI config at 06:28:42.959 and tried to resolve port label `switch-ports` at 06:28:43.755, before the new DPC had finished verification/promotion — logging `no port is matching label 'switch-ports'`. The test's 19.462s fail-fast wait gave up right at that point, but live `evetest eve ni-info vlan-switch` now shows the NI fully recovered: `state:ZNETINST_STATE_ONLINE` with ethernet1/2/3 correctly assigned.

This does **not** share a root cause with the two earlier failures in this run (`TestSwitchNetInstanceACLs`, `TestSwitchNIWithMultiplePorts`), which were `CREATING_VOLUME` container-unpack stalls under host CPU/IO oversubscription — a completely different mechanism. It is, however, a known/recurring issue per `live-ledger.md`: this exact test (`TestAccessVLANs`) has failed with this identical `no port is matching label 'switch-ports'` boot-DPC-race signature in at least three prior nightly runs (including 2026-11-23 run #45), with the same self-healing-shortly-after pattern each time, so this is a long-standing, recurring race rather than a new bug.

## [2026-11-26 -- 0.0.0-13.4-stable-b96891fd (run #60)](https://github.com/lf-edge/eve/actions/runs/45758696740)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/60/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7816 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"O4LJ4X9N" UUID:"Not Settable" biosVendor:"EFI Development Kit II / OVMF" biosVersion:"0.0.0" biosReleaseDate:"02/06/2015"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1795672029 nanos:384538616}} localName:"eth0" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usage:PhyIoUsageDedicated} dns:{DNSservers:"10.16.16.25:53"} storageList:{device:"nbd2"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/hostfs" total:266} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd11"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/clear"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd0"} storageList:{device:"nbd10"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda" total:65536} storageList:{device:"nbd1"} storageList:{device:"nbd3"} storageList:{device:"nbd8"} storageList:{device:"nbd5"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd15"} storageList:{mountPath:"/" total:3908} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd9"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd13"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/vault"} bootTime:{seconds:1795671877} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-13.4-stable-b96891fd-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"033619f4-5b57-4cb5-a99d-2f58078f2df9" lastRebootReason:"NORMAL: First boot of device - at 2026-11-26T05:45:02.449080575Z" lastRebootTime:{seconds:1795671902 nanos:449080575} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1795671989 nanos:633963131} lastSucceeded:{seconds:1795672029 nanos:384584642} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1795672029 nanos:384538616}} usage:PhyIoUsageMgmtAndApps networkUUID:"11923b14-35f2-43ed-898a-464ae3642c54" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1795671974 nanos:939444066} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"X\xfc\xe1$\x18!\xd8HBw\x8c\x89p8\xe1\n޻ʁ_s\xa7\xf5]N\xaa\xe6˥5\xfc" sha_tls_root_ca:"X\xfc\xe1$\x18!\xd8HBw\x8c\x89p8\xe1\n޻ʁ_s\xa7\xf5]N\xaa\xe6˥5\xfc"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_ADAPTER_USER_LABELS optional_capabilities:{}
```

##### Claude's conclusion

Confirmed: this is the exact same recurring failure.

**Root cause:** `checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:46:30.619 and immediately hit `getMacAddr: Can't find ifname eth1`, leaving the IO bundle's MAC permanently blank — domainmgr never retries this lookup. Live `dmesg` confirms why: the kernel renamed `eth1 → keth1` at boot+27.47s (NIM reconfiguring it for passthrough) and only renamed it back `keth1 → eth1` at boot+113.78s, so the one-shot `checkAndFillIoBundle` call landed inside that ~86s window where the interface was still named `keth1`. This is the identical timing race between NIM's interface rename and domainmgr's IO-bundle MAC lookup in `pkg/pillar/cmd/domainmgr`, down to the same log lines and file/line numbers (`domainmgr.go:3436/3441/3478`). Per the ledger this is a known, recurring issue first seen 2026-11-20 (run #30) and repeating in every subsequent nightly run (#35, #40, #45, #50, #55) through today — not a new bug. No other failure in this run shares this root cause.

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"d1cc8859-e3ae-4476-a879-ca11c1798951" appVersion:"1" AppName:"bad-image-app" state:CREATING_VOLUME volumeRefs:"9eec6d32-88d2-4b1b-99f7-37e4c439ec48"
```

##### Claude's conclusion

###### Root cause

Live inspection confirms this is a containerd unpack/snapshot-commit hang, identical to a previously diagnosed failure mode: `volumemgr.CreateVolume(9eec6d32-88d2-4b1b-99f7-37e4c439ec48#0)` fired once at `06:26:46.504` for the `library/nginx@sha256:5fa52b94...` image and never logged again (no `DONE`, no error) for the full 5+ minutes up to the current device time (`06:32:17`+). `ctr -a /run/containerd-user/containerd.sock -n eve-user-apps snapshots ls` shows the corresponding snapshot (`extract-987917443-WfkS`) still stuck in `Active` (uncommitted) state, while the device is essentially idle (`top` shows 0% CPU, only 1 running task, load average 3.04 decaying from boot) — i.e. the unpack goroutine is hung, not merely slow, since a genuinely in-progress unpack would show CPU activity.

This is a known, recurring issue: this exact test (`TestPurgeNeverActivatedApp`, same app `bad-image-app`) failed with this exact signature — `CreateVolume` firing once and never returning, leaving a dangling `Active` containerd snapshot — in the 2026-11-20 nightly (run #30), alongside `TestAppRestart` and `TestDevLocalInfo` in that same run. So this has been a known recurring containerd-unpack-hang issue dating back to at least 2026-11-20, not a new bug.

The broker shows the underlying Proxmox host (`farfalle`) at only 2% CPU utilization across 40 cores, so this isn't the separate CPU-oversubscription "slow but completing" variant also seen in this run's ledger (`TestProfile`, `TestAppLocalInfo`) — it's the pure hang variant.

No PR diff was provided for this investigation, so I'm omitting the RELATED line.
#### TestVNC

##### Failure

```

Expected
    <[]net.IP | len:0, cap:0>: nil
not to be empty
```

##### Claude's conclusion

This is a new test (only ever touched by the master-copy commit and an EVE-16.0 adaptation), with no prior appearance in the ledger — not a recurring issue, and it's unrelated to the `TestPurgeNeverActivatedApp` containerd-hang failure investigated earlier in this run (different device, different mechanism).

**Root cause:** `vnc_test.go:169-170` calls `device.GetDeviceIPAddress("ethernet0")` and asserts non-empty immediately after `device.ApplyConfig` confirms config version 1 (gotest.json: "confirmed the latest config" at `06:41:02.591`, assertion failure at `06:41:02.604` — same instant). `GetDeviceIPAddress` only reads whatever `ZInfoDevice` snapshot was last cached from pubsub (`edgedevice.go:2330-2342`, no wait/retry), and at that exact moment the device hadn't yet transitioned `BOOTING -> ONLINE` (that happened 13 seconds later, at `06:41:15`), so no info message carrying the DHCP-assigned IP for `ethernet0` had arrived yet. Live inspection confirms this: `evetest status` now shows the device fully `ONLINE` with `ethernet0` IP `172.20.20.123` — the IP did show up shortly after, just not by the time the un-retried check ran. This is a test timing bug (missing an `Eventually`/retry around the IP check, unlike the rest of the test's waits), not an EVE product defect.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

No recent changes to `dns_test.go` on this branch, consistent with this being a pre-existing flake rather than something newly introduced.

###### Root cause

This is the identical `WatchDeviceInfo` subscribe-after-send race documented in the ledger's first occurrence on 2026-11-21 (run #35) — a **known, recurring issue**. Live evidence matches exactly: `device.ApplyConfig(..., true, true)` (`dns_test.go:218`) blocks until the device's config-confirmation logic consumes the qualifying `ZInfoDevice` update, and only afterward does the test call `device.WatchDeviceInfo()` (line 233), which per `AdamClient.SubscribeToDeviceInfoMsgs`'s contract only delivers messages received *after* subscription. Live `evetest eve info -t` shows the device already reached the exact target end state — `lastSucceeded` at `06:06:13` UTC (eth0/eth1/eth2 errors cleared, eth3 retaining the expected "no DNS server available" error) — just 4 seconds before the `config-applied` checkpoint logged at `06:06:17`, meaning that one qualifying message was already gone from Adam's stream by the time the watch subscribed. Since `timer.port.testinterval`'s effective floor is 5 minutes (`NetworkTestInterval` minimum, as the test's own code comment at `dns_test.go` notes) and DPC is already healthy, no further `ZInfoDevice` publish occurs within the 420s (7-minute) `phase1Timeout`, so `Eventually(devUpdates, …).Should(Receive(...))` times out with exactly the observed "ReceiveMatcher's channel *must* receive something" error — matching run #35 down to the mechanism and near-identical timing. No other subtests in this run's gotest output show related failures, and `dns_test.go` has had no recent commits on this branch, so this isn't tied to a fresh code change — it's the same latent test-harness ordering bug recurring since 2026-11-21.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNI

##### Failure

```
timed out after 5m0.000312809s (excluding download) waiting for app "9b2d9f0d-ce3c-4d99-921b-dad48dc40f2d" (container-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This is the only test in this run, so there's no earlier failure in this run to share a root cause with. I have enough evidence now.

**Root cause:** `container-app` (volume `3deba88a-...`) is still stuck in `CREATING_VOLUME` right now, well after the test's 5-minute timeout — live `ctr -n eve-user-apps snapshots ls` on device `edge-dev` shows an `Active` (uncommitted) `extract-*` snapshot for this image's layer, and the downloaded content is already 5+ minutes old while the extract still hasn't committed. This matches the classic unpack-stall signature seen repeatedly in prior nights: live `nproc`/`vmstat` show the guest exposing only `nproc=1` against a device configured for 4 vCPUs, with `vmstat` showing a process perpetually blocked on I/O (`wa`≈21-25%, `b=1`). The broker is also under heavy load (9/12 VMs running, 70% of host RAM assigned, 2.4GiB swap in use, host load 6-7), consistent with CPU/IO oversubscription slowing the container image unpack past the test's fixed 5-minute budget. This is a **known, heavily recurring issue** per `live-ledger.md`: this exact `CREATING_VOLUME`/unpack-stall-under-CPU-oversubscription class has hit `TestLocalNetworkInstanceSuite` and many other suites in essentially every nightly run since at least 2026-11-20 (run #30), including `TestLocalNIWithMultiplePorts`, `TestLocalNetInstanceACLs`, `TestMoveAppBetweenNIs`, and others — not a new product bug. No PR diff was supplied for this run, so no relatedness judgment is needed.
#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.00082112s (excluding download) waiting for app "0893053b-d891-4886-82d4-061cd24c49f4" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

I have sufficient live evidence to form a confident conclusion.

**Root cause:** `ping1`'s root volume (`80dc4e64-...`) entered `CREATING_VOLUME` at ~06:45:00 and was still stuck there when live-checked at 06:50:59-06:51:02 (over a minute past the test's 5-minute timeout that fired at 06:50:04), finally transitioning to `CREATED_VOLUME`/`INSTALLED` only moments later. This ran concurrently with two sibling volumes (`ping2-root`, `pong-root`) that all completed within ~1ms of each other (`LastUse` timestamps 06:45:00.987-06:45:00.989), confirming simultaneous image-unpack contention across all three test apps. Live `nproc`/`uptime` on the guest show the classic oversubscription signature: `nproc=1` despite the device being configured for 4 vCPUs, with load average 5.65-5.95 and `vmstat` wa≈22-27% (blocked-on-I/O). This is the **same root cause as the earlier `TestLocalNI` failure in this same run** (which hit the identical `CREATING_VOLUME` timeout for `container-app`), and it's a **known, heavily recurring issue**: the ledger records this exact test, `TestMoveAppBetweenNIs`, failing with this identical signature (three concurrent app volume unpacks stalling past the 5-minute budget under host CPU/IO oversubscription) going back to at least 2026-11-20 (run #30), with the broader class recurring across many suites nearly every night since. No PR diff was supplied, so this is an infrastructure/environment issue, not a product regression.
#### TestFlowLog

##### Failure

```
timed out after 5m0.0019617s (excluding download) waiting for app "c45dd390-363c-49fd-988c-1765085b33e5" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Broker shows a moderately loaded host (9/12 VMs, 70% RAM assigned, 2.3GiB swap, host load ~5.5-6.3), consistent with the CPU oversubscription signature seen on the device itself.

**Root cause:** `flowlog-test-app`'s volume (`12f6090e-...`) is stuck in `CREATING_VOLUME` right now, well past the 5-minute test timeout — live `ctr -n eve-user-apps snapshots ls` shows its image-layer extraction as an `Active` (uncommitted) containerd snapshot (`extract-177290850-cEyv`), and live `app-info` confirms the app is still sitting in `CREATING_VOLUME`. Live `uptime`/`nproc`/`vmstat` on the device show the classic oversubscription signature: the guest reports only `nproc=1` against a device configured for 4 vCPUs, load average ~3.1-3.3, and `vmstat` shows a process perpetually blocked on I/O (`b=1`, `wa`≈19-25%) — matching the broker's own view of a loaded host (9/12 VMs running, 70% RAM assigned, 2.3GiB swap, host load 5.5-6.3). This is the **same root cause as the earlier `TestFlowLog` failure already investigated in this run** (recorded in `live-investigation.md`), which hit the identical `CREATING_VOLUME` stall. It's also a **known, heavily recurring issue** per `live-ledger.md`: `TestFlowLog` specifically has failed with this exact `CREATING_VOLUME`/unpack-stall-under-CPU-oversubscription signature in essentially every nightly run checked, going back to at least 2026-11-20 (run #30), including run #35 (2026-11-21) and run #55 (last night, 2026-11-25) — this is a long-standing, well-established infrastructure issue, not a new product bug.

## [2026-11-25 -- 0.0.0-13.4-stable-34c1bd8f (run #55)](https://github.com/lf-edge/eve/actions/runs/45550517810)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/55/)

### TestDeviceConnectivitySuite: failure analysis

#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x27a8851aad00>: 
    failed to execute script over SSH for app 5d33d838-97a3-48c9-80ae-e8941fde80d6: Process exited with status 141 (stderr: )
    {
        msg: "failed to execute script over SSH for app 5d33d838-97a3-48c9-80ae-e8941fde80d6: Process exited with status 141 (stderr: )",
        err: <*ssh.ExitError | 0x27a884e9f680>{
            Waitmsg: {status: 141, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

This gives enough evidence already. I have sufficient live and log evidence to form the conclusion.

###### Root cause

`TestIntermittentConnectivity` (`evetest/tests/networking/failover_test.go:900-902`) ran `ping -c 50 -w 75 http-server.test` inside the app over SSH, with the SSH call itself bounded by an 80s context timeout (`80*time.Second` passed to `RunShellScriptInsideApp`). Timestamps in `gotest.json` show the ping started at `06:45:15` and the failure fired at `06:46:35` — exactly 80s later — meaning the SSH session's context deadline expired and `session.Close()` tore down the remote `sh -s` session (`evetest/ssh.go:128-137`) while `ping` was still running, which made the app's write to a now-closed stdout raise SIGPIPE (exit 141). Live inspection confirms the SDN still has `netem ... loss 20%` applied on `eth0` (matching Phase 2 of the test), so the ping was genuinely running under 20% loss when it should have self-terminated via its own `-w 75` deadline. The likely trigger is that `http-server.test` DNS resolution (also subject to the same 20% loss on the shared link) added extra delay before `ping`'s own 75s deadline timer even started counting, leaving only 5s of margin against the outer 80s SSH timeout — too thin under lossy conditions. All other subtests in this run (`TestDHCPIPv4Only`, `TestStaticIPv4Only`, `TestDNSFunctionality`, `TestPortFailover`, `TestNetworkConfigFallback`) passed, so this isn't a shared-root-cause issue within the run. I found no prior occurrence of this test or this "status 141" failure in `live-ledger.md`, so this appears to be a new/first-seen flake, likely a timing-margin bug (insufficient slack between the ping's own deadline and the SSH call's outer timeout) rather than a product regression.
#### TestVLANSubinterfaces

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: vlan10 IP in 172.22.10.0/24, vlan20 IP in 172.22.20.0/24, eth0 IP in 192.168.77.0/24
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"SFG7R78Y"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  dns:{}  ipv4_up:true  networkErr:{description:"interface eth0: no suitable IP address available"  timestamp:{seconds:1795590473  nanos:677169203}  severity:SEVERITY_ERROR}  localName:"eth0"  proxy:{}}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"vlan10"  IPAddrs:"172.22.10.15"  defaultRouters:"172.22.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795590473  nanos:684145865}}  localName:"vlan10"  proxy:{}}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"vlan20"  IPAddrs:"172.22.20.15"  defaultRouters:"172.22.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  networkErr:{timestamp:{seconds:1795590473  nanos:676975606}}  localName:"vlan20"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageShared}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"nbd0"}  storageList:{device:"nbd1"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/hostfs"  total:266}  storageList:{device:"nbd12"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  bootTime:{seconds:1795590330}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-34c1bd8f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"e27a7459-cf47-42d3-ab52-553343077c9d"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-25T07:06:12.452633121Z"  lastRebootTime:{seconds:1795590372  nanos:452633121}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795590441  nanos:635276723}  lastSucceeded:{seconds:1795590473  nanos:684210589}  ports:{ifname:"eth0"  name:"ethernet0"  free:true  dhcpType:4  subnet:"<nil>"  proxy:{}  macAddr:"da:39:78:d0:19:f2"  dns:{}  up:true  err:{description:"interface eth0: no suitable IP address available"  timestamp:{seconds:1795590473  nanos:677169203}  severity:SEVERITY_ERROR}  usage:PhyIoUsageShared  networkUUID:"6b1fa8e2-143d-48cf-887d-b4f308be2a32"  mtu:1500}  ports:{ifname:"vlan10"  name:"vlan10"  isMgmt:true  free:true  dhcpType:4  subnet:"172.22.10.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.22.10.15"  defaultRouters:"172.22.10.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795590473  nanos:684145865}}  networkUUID:"6b1fa8e2-143d-48cf-887d-b4f308be2a32"  mtu:1500}  ports:{ifname:"vlan20"  name:"vlan20"  free:true  dhcpType:4  subnet:"172.22.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.22.20.15"  defaultRouters:"172.22.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795590473  nanos:676975606}}  networkUUID:"6b1fa8e2-143d-48cf-887d-b4f308be2a32"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795590428  nanos:371592249}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"X\xa4\xdd\x1c\x9f?\x9c\xb3\xb7V\xf0\xe5\x15\x91<\xfaL\xd24IM\x0f\x9b\"4QO\xb9\x15\xed\xa4."  sha_tls_root_ca:"X\xa4\xdd\x1c\x9f?\x9c\xb3\xb7V\xf0\xe5\x15\x91<\xfaL\xd24IM\x0f\x9b\"4QO\xb9\x15\xed\xa4."}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

Live inspection confirms `eth0` currently has **no IPv4 address at all** (`ip -4 addr show eth0` returns nothing), even though its `dhcpcd` client process is still alive, 10+ minutes after boot. Device logs show why: `dhcpcd` released the old `172.20.20.123` lease at `07:07:30.939` and began soliciting a new lease at `07:07:35.115` (right as the test's `UpdateNetworkModel` switch to the VLAN model landed at `07:07:35.016`), but at `07:07:37.473` it got offered the **stale** `172.20.20.123` address from `172.20.20.1` — a leftover from the old network model — and then never logged another `probing`/`leased`/`soliciting` line for the rest of the run. On the SDN side, the new `network-untagged` dnsmasq instance (serving `192.168.77.0/24`) only started up at `07:07:37`, and its lease log (`/run/dnsmasq/dhcpsrv-network-untagged.leases` and `.log`) shows **zero** DHCP transactions from the device ever reaching it — only periodic housekeeping entries. So the device's DHCPDISCOVER raced the SDN's teardown/bring-up of the untagged-segment DHCP server, got answered by a stray stale offer instead, and `dhcpcd` on `eth0` then simply stalled; `nim` stopped polling `dhcpcd` status for `eth0` after `07:07:57` once the overall DevicePortConfig already reported `DPC_SUCCESS` via `vlan10`/`vlan20` (the mgmt-capable ports), leaving `eth0` permanently without an address for the rest of the 5-minute wait. `vlan10` and `vlan20` both got correct addresses, so Phase 1's failure is isolated to `eth0`.

This does not share a root cause with the earlier `TestIntermittentConnectivity` failure in this run (an SSH-context-timeout/SIGPIPE issue during a lossy-network ping, unrelated to DHCP/SDN-switch races). I found no prior occurrence of `TestVLANSubinterfaces` or this stray-DHCP-offer-during-model-switch failure mode in `live-ledger.md`, so this appears to be a new/first-seen flake — a race between the SDN network-model switch and the device's DHCP client re-acquisition on the untagged port, compounded by `nim` not retrying DHCP on a non-mgmt port once the DPC as a whole already succeeded.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.000975177s (excluding download) waiting for app "9589ccd3-4050-410f-af3e-dacf07941089" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed — three volumes (ping1's `e5b4b5c8`, and two others, likely ping2/pong: `5e823eb9`, `a7ea00d7`) all finished unpacking within ~1.4s of each other around 06:02:00-06:02:01, all stuck in `CREATING_VOLUME` concurrently for ~5+ minutes due to CPU contention. No need to check further — this matches the documented pattern exactly.

**Root cause:** `ping1`'s root volume (`e5b4b5c8-...`) entered `CREATING_VOLUME` at 05:56:53 and didn't complete (`createContainerVolume ... DONE`) until 06:02:00 — a ~5m07s unpack, overrunning the test's 5-minute budget by mere seconds. This unpack ran concurrently with two sibling volumes (`5e823eb9-...`, `a7ea00d7-...`, almost certainly `ping2`/`pong`) that finished within 1-1.4s of each other, confirming simultaneous image-unpack contention. Live `uptime`/`vmstat` on the device show the classic oversubscription signature: the guest reports `nproc=1` against a device configured for 4 vCPUs, load average 4.93, with `vmstat` showing a blocked-on-I/O process (`wa`≈21%). `ping1` did in fact reach `RUNNING` shortly after (bootTime 06:02:03), confirming this was a slow-but-completing unpack rather than a true hang. This is a known, heavily recurring issue: the ledger records this exact test (`TestMoveAppBetweenNIs`) failing with an essentially identical root-cause (three concurrent app unpacks stuck in `CREATING_VOLUME` past the 5-minute timeout due to host/device CPU oversubscription) as far back as 2026-11-20 (run #30), and the broader class has recurred in nearly every nightly run since then across many other suites/tests.
#### TestLocalNetInstanceACLs

##### Failure

```
timed out after 5m0.001057881s (excluding download) waiting for app "e69a0c11-4d86-4c2b-ab09-5fb57f43a62a" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed — there's still one `Active` (uncommitted) containerd snapshot, consistent with an unpack that never completed.

###### Root cause

This is the same known issue already seen multiple times in this run and documented in `live-investigation.md`. Device logs show `acl-app-1`'s volume (`2aa2b98e-99d7-44eb-b9a5-fa7cd3c1893a#0#e69a0c11-...`) entered `CREATING_VOLUME` at 06:34:10 and `zedagent` was still logging `ActiveFileLocation is empty` every poll through my live check at 06:38:30+ — over 4.5 minutes later with no completion, and live `ctr snapshots ls` on the device confirms an `Active` (uncommitted) containerd snapshot still in progress. Live `uptime`/`nproc`/`vmstat` show the identical oversubscription signature seen throughout this run: the guest reports only `nproc=1` against a device configured for 4 vCPUs, load average 3.75, and `vmstat` shows a process blocked on I/O (`b=1`, `wa`≈15-27%).

This is the identical root cause already recorded multiple times earlier in this same run (`TestMoveAppBetweenNIs`, and others per `live-investigation.md`), and it's a heavily recurring, known issue per `live-ledger.md` — this exact test (`TestLocalNetInstanceACLs`) with this exact app name (`acl-app-1`) failed with the same `CREATING_VOLUME`/unpack-stall signature in an earlier nightly run as well, and the broader class (unpack stalls due to host/device CPU oversubscription) has recurred in nearly every nightly run since at least 2026-11-20 (run #30).
#### TestPortForwarding

##### Failure

```
timed out after 5m0.000649862s (excluding download) waiting for app "aa2b6075-2621-4799-84de-b182cdc62f81" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** App1 (`aa2b6075-...`) entered `CREATING_VOLUME` at 06:58:18, concurrently with app2 and app3's volumes also transitioning into `CREATING_VOLUME` within the same 1-2s window (06:58:17-06:58:19) — three simultaneous image unpacks competing for CPU. Live `app-info` shows app1 actually reached `RUNNING` at 07:02:55, just ~46s after the test's 07:02:09 timeout fired — a slow-but-completing unpack, not a true hang. Live `uptime`/`vmstat` confirm the same oversubscription signature: the guest reports `nproc=1` against a device configured for 4 vCPUs, load average 6.24, and `vmstat` shows ~23-29% I/O wait with a process blocked on I/O.

This is the identical root cause already recorded for `TestMoveAppBetweenNIs` and `TestLocalNetInstanceACLs` earlier in this same run (per `live-investigation.md`): host/device CPU oversubscription causing concurrent containerd image unpacks to exceed the test's fixed 5-minute timeout. It's also a known, recurring issue for this exact test: the ledger shows `TestPortForwarding` failing with this exact same `CREATING_VOLUME` timeout signature as far back as the 2026-11-20 nightly run (run #30), and the broader class of unpack-contention timeouts has recurred in nearly every nightly run since then.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestAirGapSwitchNI

##### Failure

```
timed out after 5m0.001505838s (excluding download) waiting for app "e80b571d-94a3-414d-89d3-a0c195297d95" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This confirms the app did self-resolve past `CREATING_VOLUME` — it progressed to `INSTALLED` and is now `BOOTING`, just long after the test's 5-minute timeout window.

###### Root cause

**Known, recurring host/device CPU-oversubscription issue — not a code bug.** Live inspection shows the exact same signature documented in last night's run (2026-11-24, run #50) for this identical test: the guest reports `ncpu:4` but `nproc`/`/proc/loadavg` show only 1 usable CPU with load average ~4.3/4.0/2.4 and 9-23% iowait, and `ctr -n eve-user-apps snapshots ls` shows two `extract-*` snapshots stuck `Active` (uncommitted) for the app1 image sha — i.e., the container image unpack is stalling under oversubscribed CPU/IO, not stuck or failed outright. Consistent with that, `app-info` now shows app1 has since progressed past `CREATING_VOLUME` through `INSTALLED` to `BOOTING`, confirming it eventually unblocks — just well after the test's 5-minute timeout.

This is a **known, recurring** issue per `live-ledger.md`: the identical `CREATING_VOLUME`/CPU-oversubscription timeout pattern for `TestAirGapSwitchNI` specifically appeared last night (2026-11-24, run #50), and the same root-cause class has recurred across multiple nights/suites going back to at least 2026-11-20 (run #30), 2026-11-21 (run #35), and 2026-11-23 (run #45). This is simply the same infrastructure-level stall recurring again tonight, not a new bug and not specific to switch-network-instance logic.
#### TestSwitchNetInstanceACLs

##### Failure

```
timed out after 5m0.000805938s (excluding download) waiting for app "0affbc58-dfc2-427e-b5b0-04137d48cf80" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This confirms the stall: `ec8cda75-...` (acl-app-1's volume) still has an empty `ActiveFileLocation` as of 06:15:36, continuing well past the test's timeout — the same pattern as the other failures in this run.

Root cause: this is the same host/device CPU-oversubscription stall already identified earlier in this run (and recurring across many prior nightly runs per the ledger, at least since 2026-11-20). Live `nproc` shows only 1 usable CPU against a device configured for 4 vCPUs, with `vmstat` showing load average ~4.67/3.59/1.80 and a process perpetually blocked on I/O (`b=1`, `wa`≈21–28%). `zedagent` logs confirm `acl-app-1`'s volume (`ec8cda75-...`) has had an empty `ActiveFileLocation`/`FileLocation` continuously since at least 06:13:10 through my live check at 06:15:36 — i.e. its volume unpack is still stalled under CPU/IO contention, just like `app-gw`, `app-client1/2`, and the other apps seen stuck in `CREATING_VOLUME` earlier tonight. This is the same root cause as the earlier failure(s) already investigated in this run, and it is a known, recurring infrastructure issue per `live-ledger.md` going back to at least 2026-11-20 (run #30) — not specific to `TestSwitchNetworkInstanceSuite` or switch-network-instance logic.

## [2026-11-24 -- 0.0.0-13.4-stable-34c1bd8f (run #50)](https://github.com/lf-edge/eve/actions/runs/45330205690)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/50/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"KL1H67HB"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795501991  nanos:240384077}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd5"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd10"}  storageList:{device:"nbd15"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd12"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd0"}  storageList:{device:"nbd13"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd11"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd8"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd14"}  storageList:{device:"nbd4"}  storageList:{device:"vda"  total:65536}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/hostfs"  total:266}  bootTime:{seconds:1795501852}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-34c1bd8f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"cbfa7e25-c557-4e5d-b39e-d96691485a98"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-24T06:31:18.000634749Z"  lastRebootTime:{seconds:1795501878  nanos:634749}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795501950  nanos:330260547}  lastSucceeded:{seconds:1795501991  nanos:240461537}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795501991  nanos:240384077}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"4544d211-2852-444e-886b-cc780d9b04ce"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795501939  nanos:927740776}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"{Z\x9c\x95(\xa9\xe0.\xe9Nl\x82Z!\x02 \x9c\xd9\"*\x90\xa64\x91\xdb!\x89\xf39\xdew\xa8"  sha_tls_root_ca:"{Z\x9c\x95(\xa9\xe0.\xe9Nl\x82Z!\x02 \x9c\xd9\"*\x90\xa64\x91\xdb!\x89\xf39\xdew\xa8"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

This confirms the same race: the kernel renamed `eth1 → keth1` at boot+27.66s and didn't rename it back to `eth1` until boot+99.6s, and domainmgr's one-shot IO-bundle scan at 06:32:31.628 fell inside that ~72-second window, leaving `ethernet1` permanently without a `MacAddr`/`ioAddressList` (confirmed live: `assignableAdapters` for `ethernet1` still has no `ioAddressList`).

**Root cause:** This is the identical, known recurring NIM/domainmgr interface-rename race already in the ledger for 2026-11-23 (run #45), 2026-11-22 (run #40), and 2026-11-20 (run #30) — same test, same symptom. Live logs show `domainmgr.checkAndFillIoBundle(1 eth1 ethernet1)` ran at 06:32:31.628 and hit `Can't find ifname eth1` → `found macaddr` (blank), because the kernel had renamed `eth1` to `keth1` at boot+27.66s and didn't rename it back until boot+99.6s (confirmed via live `dmesg`); this one-shot lookup is never retried, so `ethernet1`'s MAC/PCI address stays empty for the rest of the run (confirmed live via `evetest eve info`, which still shows `ethernet1` with no `ioAddressList`). This is the same `pkg/pillar/cmd/domainmgr` timing race documented in the ledger since at least 2026-11-20 — a known, recurring issue, not a new bug. No PR diff was provided for this investigation.

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 36.857s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"345efcd1-3757-43b7-be98-8c62db9a659a"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth3"  ports:"eth3"  ports:"eth0"  ports:"eth2"  ports:"eth1"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795501824  nanos:797830010}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"10.40.40.1"  port:"eth3"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.28.20.1"  port:"eth1"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"10.40.40.0/24"  port:"eth3"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"172.28.20.0/24"  port:"eth1"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

###### Root cause

This is the exact same transient-NI-error race already recorded in the ledger for `run #35` (2026‑11‑21), recurring again tonight. The test's `StopIf(niHasError)` predicate aborts the wait the instant the NI reports `ZNETINST_STATE_ERROR`, but that error is a momentary artifact of NIM/zedrouter still relabeling ports: at 06:30:41 `gotest.json` shows the app `multi-port-app` going `INVALID → INITIAL`, and 1.1s later (06:30:42.805) the NI briefly flips to `ERROR` while its `ports` list is still expressed with raw/physical ifnames (`eth3, eth0, eth2, eth1`) rather than the resolved logical names (`ethernet0‑3`), so the `internet`/`httpserver` static-route port labels transiently "match no port." The test's `StopIf` killed the wait right there, after only 36.857s of its 3‑minute budget.

Live `evetest eve ni-info multi-port-ni -t=10` confirms this was purely transient and self-healing: ~18s after the error timestamp (06:30:42 → 06:31:00-ish, second entry), ports have been relabeled to `ethernet0-3` and the state is already back to `ZNETINST_STATE_ONLINE` with the default route and `10.88.88.0/24` both correctly pinned to `ethernet0` and all four connected-subnet routes present — i.e. exactly the condition the test was waiting for, reached well within the real timeout had the wait not bailed early.

This is a known, recurring issue, not new: `live-ledger.md` records the identical mechanism and conclusion ("test-harness bug — overly strict fail-fast `StopIf(niHasError)` on a transient NIM/zedrouter port-settling race") for this same test on 2026‑11‑21 (run #35); it has now recurred on 2026‑11‑24. No other failure in this run shares this root cause, and no PR diff was provided for this investigation.
#### TestApplicationGateway

##### Failure

```
timed out after 5m0.000838799s (excluding download) waiting for app "0b1fa39c-9127-4068-b6b9-32daa9cf3311" (app-gw) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** `app-gw` entered `CREATING_VOLUME` at 06:41:52, essentially simultaneously with `app-client1` (06:41:57) and `app-client2` (06:41:58) — three container-image unpacks contending at once. Live device logs show `zedagent` has logged `ActiveFileLocation is empty for 267fdbb9-...#0#0b1fa39c-...` (app-gw's root volume) continuously from 06:41:55 through my live check at 06:47:03 — still unresolved nearly 5.5 minutes later, well past the test's 5-minute budget. Live `vmstat`/`nproc` on the device show the exact oversubscription signature seen repeatedly tonight: the guest exposes only `nproc=1` against a device configured for 4 vCPUs, with a process perpetually blocked on I/O (`b=1`, `wa`≈22-27%).

This is the same mechanism as this run's earlier `TestLocalNIWithMultiplePorts` failure only in the sense that both are transient-race-related, but the specific mechanisms differ: that one was a `StopIf(niHasError)` fail-fast on a port-relabeling race, whereas this one is a genuine unpack stall under host/device CPU contention — they don't share a root cause. However, this CREATING_VOLUME/unpack-stall-under-CPU-oversubscription class is heavily recurring per `live-ledger.md`: it has already hit `TestMoveAppBetweenNIs`, `TestFlowLog`, `TestLocalNetInstanceACLs`, `TestLocalNetInstanceACLsWithFlowLog`, and `TestAccessVLANs` earlier in this very run, and the broader class has appeared in essentially every nightly run since 2026-11-20 (run #30) across many suites. `TestApplicationGateway` itself failed once before (run #35, 2026-11-21) but with a completely different symptom (a `no port is matching label` NI-error race), so this exact CREATING_VOLUME manifestation for this test is new, but it's simply another instance of the well-established, known infrastructure issue rather than a new product bug.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 5m0.000849818s (excluding download) waiting for app "1364ec5b-e0aa-49c2-842c-8dc9d40037e5" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** Live `evetest eve logs` shows `lps-app`'s root volume (`b9be817d-d8eb-4a85-b3e2-ba67b9fc0e43`) started `CreateVolume`/`UnpackClientImage` at 07:37:11.101, running concurrently with three other `evetest-ubuntu-ctr` volume unpacks that were kicked off in the same ~2-second window (07:37:11–07:37:13). The `lps-app` unpack didn't complete (`createContainerVolume ... DONE`) until 07:40:35.627 — a ~3m24s unpack — immediately after which the app progressed to `BOOTING` at 07:40:38, and the other three concurrent unpacks finished almost simultaneously (07:40:38–07:40:39), confirming they were all competing for CPU. Live `evetest eve ssh "uptime; nproc"` confirms the signature: the guest reports only 1 vCPU with load average 4.96/3.83/1.86 on a device configured for 4 vCPUs — classic host-CPU-oversubscription causing a slow-but-completing unpack that pushed past the fixed 5-minute `CREATING_VOLUME`→`RUNNING` deadline.

This is a known, recurring issue, and specifically a repeat of `TestLPSSuite/TestProfile` itself: the exact same test failed with this exact root cause on 2026-11-21 (run #35), where the ledger notes `lps-app`'s unpack took ~2m32s amid concurrent volume creates and finished just ~15s past the deadline. The broader class (concurrent container-image unpacks exceeding the fixed 5-minute `CREATING_VOLUME` timeout under host CPU oversubscription) has recurred in nearly every nightly run since at least 2026-11-20, across many suites (including this suite's `TestAppLocalInfo`, and separately a hang-variant in `TestDevLocalInfo`). No PR diff was provided for this investigation.
#### TestAppLocalInfo

##### Failure

```
timed out after 5m0.000076841s (excluding download) waiting for app "45a9a896-2961-42c2-8cbd-b43072dc91af" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same "slow-but-completing container unpack under host CPU oversubscription" pattern already documented for this exact suite. `evetest eve logs` shows app1's volume (`ce9d464d-07d8-4f52-b6eb-726b68b0a412#0`) started `CreateVolume`/`UnpackClientImage` at 07:57:39, and as of now (08:03, well past the 5-minute `CREATING_VOLUME`→timeout boundary at 08:02:39) the containerd overlayfs snapshot `16` for this volume is still actively extracting — its `fs` directory grew from 9.7M to 66.3M in just 10 seconds, proving it's genuinely progressing, not hung. `evetest eve ssh "nproc; uptime"` shows the guest has only **1 vCPU** (configured for 4) with load average 2.1–2.3 and `top` showing that single core pegged near 100%, i.e. severe CPU oversubscription slowing the unpack past the fixed 5-minute deadline.

This is the identical root cause already identified in this very run's `live-investigation.md` (the `TestProfile` failure: fully-downloaded content stuck in `CREATING_VOLUME` due to concurrent unpacks under single-vCPU host oversubscription). Per `live-ledger.md`, this is also a known, long-recurring issue dating back to at least the 2026-11-20 nightly (run #30), and it has specifically hit `TestLPSSuite`/`TestAppLocalInfo` before, in the 2026-11-21 nightly (run #35), with the exact same signature. No PR diff was provided for this investigation.
#### TestDevLocalInfo

##### Failure

```
timed out after 5m0.001644485s (excluding download) waiting for app "593e6aed-c031-41a3-a165-3e24ae6c8807" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

`lps-app`'s volume unpack is genuinely progressing, not hung: `UnpackClientImage` for its container image started at 08:13:55, and live sampling of the overlayfs snapshot (`/persist/vault/containerd/.../snapshots/1/fs`, still an `Active`/uncommitted `extract-*` snapshot per `ctr snapshots ls`) shows it growing from 66.1M → 73.1M over ~53s (~130KB/s) across repeated checks — slow but clearly advancing. `evetest eve ssh "nproc"` shows the guest sees only **1 vCPU** despite the device being configured for 4, with load average ~2.4 and `vmstat` showing 21-25% iowait, i.e. the single-vCPU host is both CPU- and disk-contended, which is enough to push this otherwise-normal unpack past the fixed 5-minute `CREATING_VOLUME` deadline.

This matches the same CPU-oversubscription "slow-but-completing unpack" pattern already documented twice in this run's `live-investigation.md` (`TestProfile`, `TestAppLocalInfo`), though here only one volume was unpacking concurrently (no competing unpacks observed in the logs), so the slowness traces to the single-vCPU/iowait-constrained host itself rather than contention from parallel unpacks. Per `live-ledger.md`, this broad class (slow unpack vs. the fixed 5-minute `CREATING_VOLUME` timeout under host resource constraints) is a known, recurring issue dating back to at least 2026-11-20. Notably, `TestLPSSuite/TestDevLocalInfo` itself failed before, on 2026-11-21 (run #35) — but that was the different "fully hung" variant (snapshot permanently stuck at 0% growth, 0% CPU, parent layer `sha256:369ede38...`, which coincidentally is the same parent digest seen as this run's current `Active` snapshot's parent); this occurrence is the slow-but-progressing variant, not a true hang.

### TestPcibackErrorSuite: failure analysis

#### TestReportWarningsOnly

##### Failure

```

Timed out after 180.001s.
Expected to satisfy: both mismatched ports are kept in host and reported as warnings only
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"DCPB3L7U"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795504214  nanos:432687960}}  localName:"eth0"  proxy:{}}  network:{devName:"ethernet1"  dns:{}  uplink:true  networkErr:{description:"link not found for interface enpMockEth1"  timestamp:{seconds:1795504214  nanos:432855482}  severity:SEVERITY_ERROR}  localName:"enpMockEth1"  proxy:{}}  network:{devName:"ethernet2"  dns:{}  uplink:true  networkErr:{description:"link not found for interface enpMockEth2"  timestamp:{seconds:1795504214  nanos:433125907}  severity:SEVERITY_ERROR}  localName:"enpMockEth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795504214  nanos:433142858}}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtAndApps}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"}  storageList:{device:"nbd1"}  storageList:{device:"nbd12"}  storageList:{device:"nbd13"}  storageList:{device:"nbd5"}  storageList:{device:"nbd2"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd0"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd9"}  storageList:{device:"nbd8"}  bootTime:{seconds:1795504043}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-34c1bd8f-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"3edde81c-16ca-4555-ab9c-fd1662118a8f"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-24T07:08:07.116264785Z"  lastRebootTime:{seconds:1795504087  nanos:116264785}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795504197  nanos:791801646}  lastSucceeded:{seconds:1795504214  nanos:433297788}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795504214  nanos:432687960}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"2b81cef6-c1fb-4b62-a022-c0158ab11201"  mtu:1500}  ports:{ifname:"enpMockEth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"<nil>"  proxy:{}  dns:{}  err:{description:"link not found for interface enpMockEth1"  timestamp:{seconds:1795504214  nanos:432855482}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"ad60e851-f801-42dd-8c43-ad773eb50351"  cost:10}  ports:{ifname:"enpMockEth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"<nil>"  proxy:{}  dns:{}  err:{description:"link not found for interface enpMockEth2"  timestamp:{seconds:1795504214  nanos:433125907}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"9678fb55-46bb-4565-8c79-d2d5a8df5b55"  cost:20}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795504214  nanos:433142858}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"5fcf4b72-accf-4f8b-beab-4ee8af698cdd"  cost:30  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795504155  nanos:18476983}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xed\x11\x0f~\xffK\x87\x07\x8d\x83)\xb6\x19\xc8\x0f\xac79ݣ\x10\x98\xbfŚ\xe7\xdf3\xeeQ>U"  sha_tls_root_ca:"\xed\x11\x0f~\xffK\x87\x07\x8d\x83)\xb6\x19\xc8\x0f\xac79ݣ\x10\x98\xbfŚ\xe7\xdf3\xeeQ>U"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

Confirmed live: still no `err:` field on either assignableAdapters entry — the condition is stable, not a slow-to-appear race.

###### Root cause

**No PR diff was given, so this is a genuine bug reproduced live, not a new-code regression assessment.**

`TestReportWarningsOnly` times out because domainmgr never sets any `Err` on the `ethernet1`/`ethernet2` ZioBundles at all (live `evetest eve info -t` confirms both `assignableAdapters` entries still have no `err:` field, matching the paused failure snapshot) — the test expects `SEVERITY_WARNING`, but it gets *nothing*.

Live `evetest eve logs` pinpoints why: in `pkg/pillar/cmd/domainmgr/domainmgr.go:3262-3270`, the "model ifname doesn't match kernel" warning only fires when `types.IsPort(dns, ib.Ifname, "")` (name-only lookup) returns false. But live `DeviceNetworkStatus` (`/run/nim/DeviceNetworkStatus/global.json` on the device) shows NIM records the *configured* (bogus) name verbatim as `Port.IfName` — `enpMockEth1`/`enpMockEth2` — even though the real kernel interface is still `eth1`/`eth2` (confirmed by NIM's own `LastError: "link not found for interface enpMockEth1/2"` on those same port entries). Since `ib.Ifname` is also `enpMockEth1`/`enpMockEth2` (from the test's phase-2 config), the name-only `IsPort` check trivially matches, so domainmgr concludes "no mismatch" and skips the warning entirely — the only matching domainmgr warning log in this run (`07:10:40.094`, using the *real* names `eth1`/`eth2`) fired transiently during phase-1 setup, before the bogus config was even applied, and is unrelated.

This is not in `live-ledger.md` and this exact test produced no earlier failure this run, so it is not a known/recurring issue — it looks like a first-time exposure of a real gap in domainmgr's ifname-mismatch detection (it only handles the case where NIM's DeviceNetworkStatus retains the old/real ifname, not the case where NIM echoes back the unresolvable configured name), likely newly surfaced by this test (`TestReportWarningsOnly` is the newest test in the suite per its own code comment, explicitly requiring a different 4-port network model than the other scenarios).

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestAirGapSwitchNI

##### Failure

```
timed out after 5m0.000147421s (excluding download) waiting for app "32c1c9a7-6388-4b94-83fc-d038f02b9ce7" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

This confirms the signature: device reports 4 vCPUs configured but guest's own `nproc` sees only 1, with sustained load average ~4 and ~22-25% iowait — the same oversubscription stall seen in every prior CREATING_VOLUME failure this run and in past nights.

**Root cause:** `TestAirGapSwitchNI`'s app1 timed out in `CREATING_VOLUME` because its container image unpack stalled under host/device CPU oversubscription, not because of any switch-network-instance bug. Device logs show the `app1-image` content tree finished downloading/loading into CAS at 06:05:12.8 and `UnpackClientImage` started at 06:05:15.163, but live inspection shows it's still not done — `ctr snapshot ls` on the device shows two `extract-*` snapshots stuck `Active` (uncommitted) for the same image sha, and `uptime`/`vmstat` show the guest sees only `nproc=1` with load average 4.34/4.01/2.26 and ~22-25% iowait, even though the device is configured for `ncpu:4`. This is the identical root-cause class recorded repeatedly in `live-ledger.md` for this and the previous two nightly runs (2026-11-20 run #30, 2026-11-21 run #35, 2026-11-23 run #45 — the latter in this very suite's `TestSwitchNetInstanceACLsWithFlowLog`), so it's a known, long-standing recurring infrastructure issue (since at least 2026-11-20), not a new bug — and `TestAirGapSwitchNI` itself had not previously appeared in the ledger (it passed in run #45 last night), so this is simply the stall hitting a new subtest tonight.
#### TestAccessVLANs

##### Failure

```

Told to stop trying after 50.074s.
Stop waiting for: NI is ONLINE
Network instance is in error state
networkID:"828061ea-8512-4d0a-a0e4-52ed3c690dd5"  networkVersion:"1"  instType:1  displayname:"vlan-switch"  bridgeNum:1  networkErr:{description:"failed to select ports for network instance 828061ea-8512-4d0a-a0e4-52ed3c690dd5: no port is matching label 'switch-ports'"  timestamp:{seconds:1795502552  nanos:297572868}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500
```

##### Claude's conclusion

Confirmed final state is fully `ZNETINST_STATE_ONLINE` with all three ports assigned — self-healing, not persistent misconfiguration.

**Root cause:** This is the boot-time DPC-promotion race. Device logs show `edge-dev` did a first boot (`Default RebootReason: NORMAL: First boot of device` at 06:40:24.163) and came up on the fallback `lastresort` DPC (bare eth0/eth1, no `switch-ports` label). The real `zedagent` DPC (which carries `SharedLabels:[switch-ports]` on ethernet1-3) was only inserted at 06:41:52.109 and its verification/activation was still in progress (started 06:42:04.911) when zedrouter applied the `vlan-switch` NI config at 06:42:31.153 — it tried to resolve port label `switch-ports` at 06:42:32.297 and logged `no port is matching label 'switch-ports'` because the `zedagent` DPC hadn't finished becoming current yet. The device then finished promoting/reconciling the DPC and the NI reconciler activated `vlan-switch` with all three ports at 06:42:56.392; live `evetest eve ni-info vlan-switch` right now confirms the NI is fully `ZNETINST_STATE_ONLINE`, ports ethernet1/2/3 assigned — the test's 50s fail-fast wait simply gave up before this settled.

This is the identical race documented in `live-ledger.md` for the very same test (`TestAccessVLANs`) in last night's run (2026-11-23, run #45), where it also failed with `no port is matching label 'switch-ports'` and also self-healed shortly after. So this is a known, recurring issue going back at least to last night's run, and it's the same general "lastresort→zedagent DPC promotion racing a fail-fast NI-error wait" class that the ledger has also seen with different trigger labels (`ethernet0`) in earlier runs. It does **not** share a root cause with this run's only other investigated failure (`TestAirGapSwitchNI`, a `CREATING_VOLUME`/CPU-oversubscription timeout) — that's a different mechanism entirely.

## [2026-11-23 -- 0.0.0-13.4-stable-f31777e9 (run #45)](https://github.com/lf-edge/eve/actions/runs/45115071117)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/45/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"4RSX3TNS"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795411584  nanos:891548851}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd12"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd0"}  storageList:{device:"nbd13"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/"  total:3908}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/hostfs"  total:266}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd15"}  storageList:{device:"nbd9"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{device:"nbd8"}  bootTime:{seconds:1795411427}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-f31777e9-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"fce640db-eb89-48d6-af16-feb31f2a7467"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-23T05:24:12.183119915Z"  lastRebootTime:{seconds:1795411452  nanos:183119915}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795411541  nanos:28253318}  lastSucceeded:{seconds:1795411584  nanos:891607428}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795411584  nanos:891548851}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"aece673b-d110-4688-a885-8f6c09ce9f6e"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795411524  nanos:43018450}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x12\xfc\xd7\xd5ea\xe7dT\x9c`u\xf3*\xcdzP}\xf8\xb8]J\x7f\x1d\xa7\xba\x14Ύ\xa3\xf2)"  sha_tls_root_ca:"\x12\xfc\xd7\xd5ea\xe7dT\x9c`u\xf3*\xcdzP}\xf8\xb8]J\x7f\x1d\xa7\xba\x14Ύ\xa3\xf2)"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

**Root cause:** This is the identical, known recurring failure already in the ledger for 2026-11-22 (run #40) and 2026-11-20 (run #30) — same test, same symptom (`ethernet1`/eth1 shows up as an assignable adapter but with no MAC). Live `evetest eve logs` shows `domainmgr.checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:25:44.819 and hit `Can't find ifname eth1` → `found macaddr` (blank), permanently leaving `ethernet1`'s `MacAddr` empty since that one-shot lookup is never retried (confirmed by current `evetest eve info` still showing `assignableAdapters:{...name:"ethernet1" usage:PhyIoUsageDedicated}` with no `ioAddressList`). Live `dmesg` confirms the race: the kernel renamed `eth1 → keth1` at boot+26.15s (NIM reconfiguring it to dedicated/passthrough use) and didn't rename it back to `eth1` until boot+117.06s, and domainmgr's single IO-bundle scan landed right in/at the edge of that ~91-second window where the interface wasn't named `eth1`. This is the same timing race between NIM's interface rename and domainmgr's IO-bundle MAC lookup in `pkg/pillar/cmd/domainmgr` documented in the ledger since at least 2026-11-20 — a known, recurring issue, not a new bug. No PR diff was provided for this investigation.

### TestAppsSuite: failure analysis

#### TestVGAPassthroughNoHostAccess

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x3a887b4e55c0>: 
    bpftrace-compiler failed: exit status 2; its last output:
    #32 0.368 time="2026-11-23T06:26:31Z" level=info msg="starting syft scanner for buildkit v1.12.1"
    #32 DONE 1.4s
    
    #33 exporting to oci image format
    #33 exporting layers
    #33 exporting layers 5.4s done
    #33 exporting manifest sha256:bb99ea532b45f19876c3e7d7e55bc90d0792626eae9f49a14e2122903d4c8c9d done
    #33 exporting config sha256:ad57d84249765fc5ff9f139f3c5a57a4aab45f6a73d2eaa28d6d345fce406ebf done
    #33 exporting attestation manifest sha256:7e910590dc794c45e97444e22ccf9856d9e9e99cf5581a714a4473f8901ef416 done
    #33 exporting manifest list sha256:7932e51098f584ab4bb8376c29c3892490e6f59ec7dedc8d2de96d216eb047d9 done
    #33 sending tarball
    #33 sending tarball 0.6s done
    #33 DONE 6.0s
    time="2026-11-23T06:26:40Z" level=info msg="Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc"
    time="2026-11-23T06:26:40Z" level=info msg="Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling"
    time="2026-11-23T06:26:49Z" level=info msg="Add init containers:"
    time="2026-11-23T06:26:49Z" level=info msg="Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d"
    time="2026-11-23T06:26:50Z" level=info msg="Create outputs:"
    time="2026-11-23T06:26:50Z" level=info msg="  /var/tmp/bpftrace-image4239955972/linuxkit-squashfs.img"
    2026/11/23 06:27:03 running ["/usr/bin/qemu-system-x86_64" "-smp" "1" "-nographic" "-m" "256" "-device" "virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67" "-netdev" "user,id=t0" "-kernel" "/var/tmp/bpftrace-image4239955972/linuxkit-kernel" "-hda" "/var/tmp/bpftrace-image4239955972/linuxkit-squashfs.img" "-fsdev" "local,id=dev,path=/var/tmp/bpftrace-9pshare585906703,security_model=mapped,multidevs=remap" "-device" "virtio-9p-pci,fsdev=dev,mount_tag=9pmount" "-append" "root=/dev/sda units=compile console=null quiet"]
    2026/11/23 06:27:22 Running bpftrace ...
    2026/11/23 06:27:22 Running bpftrace program
    panic: runtime error: invalid memory address or nil pointer dereference
    [signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]
    
    goroutine 1 [running]:
    main.(*eveSSHClient).close(0x2c899c78d590)
    	/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b
    main.(*sshRun).end(0x2c899ca05820?)
    	/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16
    main.newRunSSHCmd.func1(0x2c899c7cad00?, {0x2c899c780240, 0x2, 0x111f88e?})
    	/eve-tools/bpftrace-compiler/main.go:375 +0x1f8
    github.com/spf13/cobra.(*Command).execute(0x2c899c7c6608, {0x2c899c7801e0, 0x6, 0x6})
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b
    github.com/spf13/cobra.(*Command).ExecuteC(0x2c899c7c6008)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f
    github.com/spf13/cobra.(*Command).Execute(...)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039
    main.main()
    	/eve-tools/bpftrace-compiler/main.go:138 +0x633
    {
        msg: "bpftrace-compiler failed: exit status 2; its last output:\n#32 0.368 time=\"2026-11-23T06:26:31Z\" level=info msg=\"starting syft scanner for buildkit v1.12.1\"\n#32 DONE 1.4s\n\n#33 exporting to oci image format\n#33 exporting layers\n#33 exporting layers 5.4s done\n#33 exporting manifest sha256:bb99ea532b45f19876c3e7d7e55bc90d0792626eae9f49a14e2122903d4c8c9d done\n#33 exporting config sha256:ad57d84249765fc5ff9f139f3c5a57a4aab45f6a73d2eaa28d6d345fce406ebf done\n#33 exporting attestation manifest sha256:7e910590dc794c45e97444e22ccf9856d9e9e99cf5581a714a4473f8901ef416 done\n#33 exporting manifest list sha256:7932e51098f584ab4bb8376c29c3892490e6f59ec7dedc8d2de96d216eb047d9 done\n#33 sending tarball\n#33 sending tarball 0.6s done\n#33 DONE 6.0s\ntime=\"2026-11-23T06:26:40Z\" level=info msg=\"Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc\"\ntime=\"2026-11-23T06:26:40Z\" level=info msg=\"Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling\"\ntime=\"2026-11-23T06:26:49Z\" level=info msg=\"Add init containers:\"\ntime=\"2026-11-23T06:26:49Z\" level=info msg=\"Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d\"\ntime=\"2026-11-23T06:26:50Z\" level=info msg=\"Create outputs:\"\ntime=\"2026-11-23T06:26:50Z\" level=info msg=\"  /var/tmp/bpftrace-image4239955972/linuxkit-squashfs.img\"\n2026/11/23 06:27:03 running [\"/usr/bin/qemu-system-x86_64\" \"-smp\" \"1\" \"-nographic\" \"-m\" \"256\" \"-device\" \"virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67\" \"-netdev\" \"user,id=t0\" \"-kernel\" \"/var/tmp/bpftrace-image4239955972/linuxkit-kernel\" \"-hda\" \"/var/tmp/bpftrace-image4239955972/linuxkit-squashfs.img\" \"-fsdev\" \"local,id=dev,path=/var/tmp/bpftrace-9pshare585906703,security_model=mapped,multidevs=remap\" \"-device\" \"virtio-9p-pci,fsdev=dev,mount_tag=9pmount\" \"-append\" \"root=/dev/sda units=compile console=null quiet\"]\n2026/11/23 06:27:22 Running bpftrace ...\n2026/11/23 06:27:22 Running bpftrace program\npanic: runtime error: invalid memory address or nil pointer dereference\n[signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]\n\ngoroutine 1 [running]:\nmain.(*eveSSHClient).close(0x2c899c78d590)\n\t/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b\nmain.(*sshRun).end(0x2c899ca05820?)\n\t/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16\nmain.newRunSSHCmd.func1(0x2c899c7cad00?, {0x2c899c780240, 0x2, 0x111f88e?})\n\t/eve-tools/bpftrace-compiler/main.go:375 +0x1f8\ngithub.com/spf13/cobra.(*Command).execute(0x2c899c7c6608, {0x2c899c7801e0, 0x6, 0x6})\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b\ngithub.com/spf13/cobra.(*Command).ExecuteC(0x2c899c7c6008)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f\ngithub.com/spf13/cobra.(*Command).Execute(...)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039\nmain.main()\n\t/eve-tools/bpftrace-compiler/main.go:138 +0x633",
        err: <*exec.ExitError | 0x3a887b4e55a0>{
            ProcessState: {
                pid: 135,
                status: 512,
                rusage: {
                    Utime: {Sec: 24, Usec: 367341},
                    Stime: {Sec: 2, Usec: 490798},
                    Maxrss: 532252,
                    Ixrss: 0,
                    Idrss: 0,
                    Isrss: 0,
                    Minflt: 266931,
                    Majflt: 436,
                    Nswap: 0,
                    Inblock: 154856,
                    Oublock: 1338928,
                    Msgsnd: 0,
                    Msgrcv: 0,
                    Nsignals: 0,
                    Nvcsw: 110728,
                    Nivcsw: 27264,
                },
            },
            Stderr: nil,
        },
    }
occurred
```

##### Claude's conclusion

Empty directory — no additional artifacts collected yet beyond what's in gotest.json, which already matches the failure report given. The evidence is conclusive without needing to touch the live device.

**Root cause:** This is the exact same bug recorded in the ledger for the last two consecutive nights — `main.(*eveSSHClient).close()` at `eve-tools/bpftrace-compiler/ssh-client.go:152` unconditionally calls `s.rStdout.Close()`, but `rStdout` is only populated on the SFTP-fallback path; on the normal success path (`sftp.NewClient`) it stays `nil`, causing a SIGSEGV nil-pointer panic in `bpftrace-compiler` whenever it tears down its SSH session after running a bpftrace program inside the QEMU sandbox VM. Tonight's stack trace (`eveSSHClient.close` → `ssh-client.go:152` → `sshRun.end` → `main.go:375`) is byte-for-byte identical in structure to 2026-11-22 (run #40) and 2026-11-21 (run #35) — only PIDs/pointer addresses differ, as expected from independent runs. This is a known, recurring, host-tool-side bug (unrelated to the EVE device or SDN) dating back to at least 2026-11-21, now hitting for a third consecutive night. No other failure in this run shares this root cause, and since no PR diff was given for this investigation, no RELATED line is produced.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0xde713749650
to receive something.
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same DPC-fallback timing race documented in the ledger's `run #35` entry for this exact test, not a new bug.

- **Live DeviceNetworkStatus** (`evetest eve ssh`) shows eth0 still has `IsMgmt:true` with its own direct DHCP lease (`10.60.10.104`, `Dhcp:4`), and `LastSucceeded:06:34:21` just before the firewall was applied, then `LastFailed:06:37:58` with `LastError: ... send via eth0 with src IP 10.60.10.104: ... deadline exceeded`. The device config (`evetest eve config`) sets `eth0` as `PhyIoUsageShared` (not `Dedicated`), so NIM/zedagent continues to treat it as an independent management uplink in parallel with the app-routed path, rather than ceding it entirely to the gateway app.
- **adam-stdout** shows the controller last heard from EVE's direct IP `10.60.10.104` at `06:34:27` (right when the "firewall restricted" firewall rules were applied, allowing only `10.60.10.150`), then total silence until `06:38:29`, when traffic finally starts arriving from `10.60.10.150` (the gateway app's NATed WAN VIF) — about 4 minutes after the firewall change and ~62s after the test's 180s timeout at `06:37:27`.
- This matches run #35's (2026-11-21) root cause almost exactly: EVE's stale direct-eth0 DPC keeps operating alongside the app-routed path until NIM's port-test/retest timers (`timer.port.test*` ~60s each) expire and it fails over to the app route, which consistently takes ~4 minutes — well over the test's 180s budget for `"firewall restricted, check 1/2"`.

This **is a known, recurring issue** per `live-ledger.md`, first documented in run #35 (2026-11-21) and recurring again tonight (run #41, 2026-11-23); it does not share a root cause with the other failures in this run (e.g., `TestDNSFunctionality`'s earlier-in-run subscription race was a distinct `WatchDeviceInfo` timing issue). No PR diff was provided for this investigation, so I can't assess relatedness to a specific change.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.000206726s (excluding download) waiting for app "30f799c4-6055-4556-8367-a4ba78a0b6af" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** Live evidence confirms this is the same host-CPU-oversubscription stall seen before. `evetest eve logs` shows `ping1`'s volume unpack (`UnpackClientImage` for `2b4e7b4f-14ff-40fd-8da3-b36b4bc9c7c4#0`) started at 06:14:52.026, but `FileLocation is empty for 2b4e7b4f-...` is still being logged every poll right up through 06:18:53 — the unpack still hadn't finished when the test's 5-minute deadline hit at 06:18:42. Crucially, `ping2` and `pong`'s volumes (`CreateVolume`/`UnpackClientImage`) all started within the same ~1-second window (06:14:52.021–06:14:53.094), so three container-image unpacks were competing for CPU simultaneously. Live `evetest eve ssh "uptime; nproc"` shows the guest reports only 1 vCPU visible with load average 5.32/4.89/2.72, on a device configured for 4 vCPUs — the same oversubscription signature documented repeatedly before.

This is a known, recurring issue, not new: the ledger records this exact test (`TestMoveAppBetweenNIs`, app `ping1`, three concurrent `ping1`/`ping2`/`pong` unpacks, `CREATING_VOLUME`→timeout) failing with an essentially identical root-cause writeup on 2026-11-20 (run #30), and the broader class (apps stuck in `CREATING_VOLUME` past the fixed 5-minute timeout due to host/device CPU oversubscription during concurrent image unpacks) has recurred in nearly every nightly run since then (2026-11-20, 2026-11-21, 2026-11-22), hitting many different suites. No PR diff was given for this investigation.
#### TestFlowLog

##### Failure

```
timed out after 5m0.000894873s (excluding download) waiting for app "6d52f5ae-543f-4aac-8983-5d69b3286989" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed: `UnpackClientImage` started at 06:42:27.310 and still has not completed as of 06:47:32 live — ~5m05s stuck, matching the `Active`/uncommitted containerd snapshot I found directly on the device. That's enough evidence; no need for further checks.

###### Root cause

The app `flowlog-test-app` (`6d52f5ae-...`) got stuck in `CREATING_VOLUME` because its container-image unpack never completed within the timeout. Device logs show `volumemgr.CreateVolume`/`zedbox.UnpackClientImage` fired at `06:42:27.310` for volume `90693637-...`, and `zedagent` is still logging `FileLocation is empty for 90693637-...` every poll through `06:47:32` live — over 5 minutes later, with no completion log ever appearing. Live inspection of the device's user-containerd confirms the corresponding snapshot `extract-607245455-TKTz` is still `Active` (uncommitted), and `evetest eve ssh "uptime; nproc"` shows the guest reports only 1 vCPU visible with load average 3.97/3.15/2.27 on a device configured for 4 vCPUs — the same CPU-oversubscription signature as the other failures.

This is the identical root cause already recorded for three earlier failures in this same run (`TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`) in `live-investigation.md`. It's also a known, heavily recurring issue per `live-ledger.md`: this exact test name, app name (`flowlog-test-app`), and failure signature appeared in an earlier nightly run as well, and the broader class of `CREATING_VOLUME`/unpack-timeout failures due to host CPU oversubscription has recurred in essentially every nightly run since at least 2026-11-20.
#### TestLocalNetInstanceACLs

##### Failure

```
timed out after 5m0.000227299s (excluding download) waiting for app "e6dc7f3e-cf9f-4e69-8125-01cc55954a8f" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

`UnpackClientImage`/`CreateVolume` started at 06:54:01.772-06:54:01.776 and as of my live check (06:58:40+) is still not complete — nearly 5 minutes and counting with no completion log, confirming the unpack genuinely stalled rather than just being slow-but-finishing-late.

**Root cause:** This is the same host/device CPU-oversubscription stall seen throughout this run and prior ones. `acl-app-1`'s root volume (`4054a655-...`, container `evetest-ubuntu-ctr`) began `CreateVolume`/`UnpackClientImage` at 06:54:01.772-06:54:01.776, and `zedagent` was still logging `FileLocation is empty` every few seconds through 06:58:19 — still incomplete as of my live check at 06:58:40, well past the 5-minute deadline. Live `evetest eve ssh "uptime; nproc; vmstat"` confirms the signature: the guest reports only `nproc=1` with load average 3.28 against a device configured for 4 vCPUs, and `vmstat` shows a process perpetually blocked on I/O (`b=1-2`, `wa`≈23-25%). This matches the same root cause already recorded for earlier failures in this run (`TestMoveAppBetweenNIs`, `TestFlowLog`) in `live-investigation.md`, and is a known, heavily recurring issue per `live-ledger.md` — the identical `CREATING_VOLUME`/unpack-stall pattern (including this exact app name `acl-app-1` with the same container image) has appeared in nightly runs since at least 2026-11-20 (run #30), across many different suites.
#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000986762s (excluding download) waiting for app "a4d95045-383c-472b-8347-06011bd43ebb" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Confirmed the same pattern once more, live and at the right timestamp. `CreateVolume`/`UnpackClientImage` for `acl-app-1`'s volume `3c836801-04ec-4827-9a8e-87e9fa40e473#0` started at 07:04:07.381-385, and `zedagent` is still logging `ActiveFileLocation is empty` for that volume every poll through 07:08:18 live — over 5 minutes later, never completing. Live `evetest eve ssh "uptime; nproc"` again shows the guest exposing only 1 vCPU with load average 4.52/3.76/1.96 on a device sized for 4 vCPUs.

This is the identical root cause already recorded three times earlier in this same run (`TestMoveAppBetweenNIs`, `TestFlowLog`, `TestLocalNetInstanceACLs`), all in `live-investigation.md`, and it's a heavily recurring, known issue per `live-ledger.md`: the `CREATING_VOLUME`/unpack-stall-under-CPU-oversubscription class has appeared in nearly every nightly run since at least 2026-11-20 (run #30), across many different suites and apps. No PR diff was given for this investigation.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestAccessVLANs

##### Failure

```
timed out after 5m0.000451337s (excluding download) waiting for app "ec5e1e5e-3b20-4fa1-a833-7ec620ea2f2d" (vlan100-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms the app genuinely never finished creating its volume — not a hang in the test harness. `vlan100-app` was created at 06:40:28, immediately hit a transient boot-time networking race (`volumemgr`: `No IP management port addresses with cost <= 0`, logged at 06:40:30 and again at 06:42:11) that delayed it from reaching `CREATING_VOLUME`/`CreateVolume`+`UnpackClientImage` until 06:42:15 — eating ~1m45s of the 5‑minute budget before the unpack even started. The unpack then stalled: `evetest eve logs` shows no completion log for it as of the current live check (06:46+, ~4 minutes after it started), and `app-info` still reports `state:CREATING_VOLUME`. Live `vmstat` on the device shows I/O-wait pegged at 23–28% with a process perpetually blocked (`b=1-2`), while the guest reports only `nproc=1` against a load average of 5.51 — the same CPU/disk-oversubscription signature already documented repeatedly in `live-ledger.md`.

This is the same general failure class (boot-time DPC/networking race compounding with host CPU/I/O oversubscription to blow the fixed 5‑minute `CREATING_VOLUME` timeout) that the ledger records as known and recurring since at least 2026-11-20 (run #30), and which hit this same suite earlier tonight (`TestSwitchNetInstanceACLsWithFlowLog`, also a `CREATING_VOLUME` timeout) and last night (run #40, `TestControllerFaultsSuite`/`reported-app`, with the identical "No IP management port addresses with cost <= 0" boot-race symptom). Note that `TestAccessVLANs` itself failed in last night's run (#40) too, but with a *different* symptom (`no port is matching label 'switch-ports'` NI-error race) — so this exact `CREATING_VOLUME` manifestation for `TestAccessVLANs` is new, but it's a recurrence of the well-established oversubscription/boot-race infrastructure issue, not a new product bug.

No PR diff was given for this investigation, so no RELATED line.

## [2026-11-22 -- 0.0.0-13.4-stable-f31777e9 (run #40)](https://github.com/lf-edge/eve/actions/runs/44987448140)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/40/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"MBINJGEY"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795326980  nanos:695321106}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd0"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/"  total:3908}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd13"}  storageList:{device:"nbd14"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/hostfs"  total:266}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd11"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{device:"nbd4"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd1"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  bootTime:{seconds:1795326827}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-f31777e9-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"911821d3-7028-4bde-bffa-d82395ef62da"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-22T05:54:11.536894085Z"  lastRebootTime:{seconds:1795326851  nanos:536894085}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795326940  nanos:255703202}  lastSucceeded:{seconds:1795326980  nanos:695378058}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795326980  nanos:695321106}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"4f9d035d-0363-418d-b9e7-263273811265"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795326927  nanos:18291490}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xd0\x10\x98\xbeX\xb9\x0b\xf6\x90\x0bſ\xc3A\x119O\xc7+X.\xd6WkMxp\x9ew\x0f\xaa\xba"  sha_tls_root_ca:"\xd0\x10\x98\xbeX\xb9\x0b\xf6\x90\x0bſ\xc3A\x119O\xc7+X.\xd6WkMxp\x9ew\x0f\xaa\xba"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

I have enough live evidence to confirm this matches the known pattern. Writing the conclusion now.

**Root cause:** This is the identical failure already recorded in the ledger for 2026-11-20 (run #30) — same test, same symptom (`ethernet1`/eth1 shows up as an assignable adapter but with no MAC), and the same underlying log signature. Live `logread` shows `domainmgr.checkAndFillIoBundle(1 eth1 ethernet1)` ran once at 05:55:41.104 and hit `getMacAddr: Can't find ifname eth1`, leaving the IO bundle's `MacAddr` permanently blank since that one-time lookup is never retried. Live `dmesg` confirms why: the kernel renamed the interface `eth1 → keth1` at boot+26.67s (NIM reconfiguring it from uplink to dedicated/passthrough) and didn't rename it back to `eth1` until boot+114.27s, so the single `checkAndFillIoBundle` call at boot+~90s landed squarely inside that ~88-second window where the interface was named `keth1`, not `eth1` — a timing race in `pkg/pillar/cmd/domainmgr` between NIM's interface-rename and domainmgr's IO-bundle MAC lookup. This is a known, recurring issue dating back to at least 2026-11-20 (run #30), not a new bug, and no other failure in this run shares this root cause (the `TestAppNICsSuite` run otherwise has no other reported failures yet).

### TestAppsSuite: failure analysis

#### TestVGAPassthroughNoHostAccess

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x25607e78c020>: 
    bpftrace-compiler failed: exit status 2; its last output:
    #32 0.197 time="2026-11-22T07:47:41Z" level=info msg="starting syft scanner for buildkit v1.12.1"
    #32 DONE 1.2s
    
    #33 exporting to oci image format
    #33 exporting layers
    #33 exporting layers 5.7s done
    #33 exporting manifest sha256:e3b12b3cb4e37969f817048a500fa2993a1eef4eedb4626f2829d755a18b3c3e done
    #33 exporting config sha256:974175beb364997728eb4fe7e4bed8c8aaf492e78134a6d18703c262671ea5ed done
    #33 exporting attestation manifest sha256:b311f0b5aca2cb2063c651d377afd4c55c4a45b50400e6519853137989273554 done
    #33 exporting manifest list sha256:6d0e3edda478282fb7ab478c561fa0d7e2d696d7a537b0a971d7a6ace1743931 done
    #33 sending tarball
    #33 sending tarball 0.5s done
    #33 DONE 6.2s
    time="2026-11-22T07:47:50Z" level=info msg="Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc"
    time="2026-11-22T07:47:50Z" level=info msg="Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling"
    time="2026-11-22T07:47:59Z" level=info msg="Add init containers:"
    time="2026-11-22T07:47:59Z" level=info msg="Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d"
    time="2026-11-22T07:48:01Z" level=info msg="Create outputs:"
    time="2026-11-22T07:48:01Z" level=info msg="  /var/tmp/bpftrace-image541678727/linuxkit-squashfs.img"
    2026/11/22 07:48:14 running ["/usr/bin/qemu-system-x86_64" "-smp" "1" "-nographic" "-m" "256" "-device" "virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67" "-netdev" "user,id=t0" "-kernel" "/var/tmp/bpftrace-image541678727/linuxkit-kernel" "-hda" "/var/tmp/bpftrace-image541678727/linuxkit-squashfs.img" "-fsdev" "local,id=dev,path=/var/tmp/bpftrace-9pshare2519399626,security_model=mapped,multidevs=remap" "-device" "virtio-9p-pci,fsdev=dev,mount_tag=9pmount" "-append" "root=/dev/sda units=compile console=null quiet"]
    2026/11/22 07:48:33 Running bpftrace ...
    2026/11/22 07:48:33 Running bpftrace program
    panic: runtime error: invalid memory address or nil pointer dereference
    [signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]
    
    goroutine 1 [running]:
    main.(*eveSSHClient).close(0x8611d765d10)
    	/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b
    main.(*sshRun).end(0x8611d8261d0?)
    	/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16
    main.newRunSSHCmd.func1(0x8611d7be800?, {0x8611d7c20c0, 0x2, 0x111f88e?})
    	/eve-tools/bpftrace-compiler/main.go:375 +0x1f8
    github.com/spf13/cobra.(*Command).execute(0x8611d7aa308, {0x8611d7c2060, 0x6, 0x6})
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b
    github.com/spf13/cobra.(*Command).ExecuteC(0x8611d58bb08)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f
    github.com/spf13/cobra.(*Command).Execute(...)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039
    main.main()
    	/eve-tools/bpftrace-compiler/main.go:138 +0x633
    {
        msg: "bpftrace-compiler failed: exit status 2; its last output:\n#32 0.197 time=\"2026-11-22T07:47:41Z\" level=info msg=\"starting syft scanner for buildkit v1.12.1\"\n#32 DONE 1.2s\n\n#33 exporting to oci image format\n#33 exporting layers\n#33 exporting layers 5.7s done\n#33 exporting manifest sha256:e3b12b3cb4e37969f817048a500fa2993a1eef4eedb4626f2829d755a18b3c3e done\n#33 exporting config sha256:974175beb364997728eb4fe7e4bed8c8aaf492e78134a6d18703c262671ea5ed done\n#33 exporting attestation manifest sha256:b311f0b5aca2cb2063c651d377afd4c55c4a45b50400e6519853137989273554 done\n#33 exporting manifest list sha256:6d0e3edda478282fb7ab478c561fa0d7e2d696d7a537b0a971d7a6ace1743931 done\n#33 sending tarball\n#33 sending tarball 0.5s done\n#33 DONE 6.2s\ntime=\"2026-11-22T07:47:50Z\" level=info msg=\"Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc\"\ntime=\"2026-11-22T07:47:50Z\" level=info msg=\"Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling\"\ntime=\"2026-11-22T07:47:59Z\" level=info msg=\"Add init containers:\"\ntime=\"2026-11-22T07:47:59Z\" level=info msg=\"Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d\"\ntime=\"2026-11-22T07:48:01Z\" level=info msg=\"Create outputs:\"\ntime=\"2026-11-22T07:48:01Z\" level=info msg=\"  /var/tmp/bpftrace-image541678727/linuxkit-squashfs.img\"\n2026/11/22 07:48:14 running [\"/usr/bin/qemu-system-x86_64\" \"-smp\" \"1\" \"-nographic\" \"-m\" \"256\" \"-device\" \"virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67\" \"-netdev\" \"user,id=t0\" \"-kernel\" \"/var/tmp/bpftrace-image541678727/linuxkit-kernel\" \"-hda\" \"/var/tmp/bpftrace-image541678727/linuxkit-squashfs.img\" \"-fsdev\" \"local,id=dev,path=/var/tmp/bpftrace-9pshare2519399626,security_model=mapped,multidevs=remap\" \"-device\" \"virtio-9p-pci,fsdev=dev,mount_tag=9pmount\" \"-append\" \"root=/dev/sda units=compile console=null quiet\"]\n2026/11/22 07:48:33 Running bpftrace ...\n2026/11/22 07:48:33 Running bpftrace program\npanic: runtime error: invalid memory address or nil pointer dereference\n[signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]\n\ngoroutine 1 [running]:\nmain.(*eveSSHClient).close(0x8611d765d10)\n\t/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b\nmain.(*sshRun).end(0x8611d8261d0?)\n\t/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16\nmain.newRunSSHCmd.func1(0x8611d7be800?, {0x8611d7c20c0, 0x2, 0x111f88e?})\n\t/eve-tools/bpftrace-compiler/main.go:375 +0x1f8\ngithub.com/spf13/cobra.(*Command).execute(0x8611d7aa308, {0x8611d7c2060, 0x6, 0x6})\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b\ngithub.com/spf13/cobra.(*Command).ExecuteC(0x8611d58bb08)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f\ngithub.com/spf13/cobra.(*Command).Execute(...)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039\nmain.main()\n\t/eve-tools/bpftrace-compiler/main.go:138 +0x633",
        err: <*exec.ExitError | 0x25607e2538e0>{
            ProcessState: {
                pid: 1683,
                status: 512,
                rusage: {
                    Utime: {Sec: 24, Usec: 599271},
                    Stime: {Sec: 2, Usec: 447122},
                    Maxrss: 534000,
                    Ixrss: 0,
                    Idrss: 0,
                    Isrss: 0,
                    Minflt: 285064,
                    Majflt: 428,
                    Nswap: 0,
                    Inblock: 125168,
                    Oublock: 1338928,
                    Msgsnd: 0,
                    Msgrcv: 0,
                    Nsignals: 0,
                    Nvcsw: 118895,
                    Nivcsw: 28278,
                },
            },
            Stderr: nil,
        },
    }
occurred
```

##### Claude's conclusion

**Root cause:** `eveSSHClient.close()` at `eve-tools/bpftrace-compiler/ssh-client.go:152` unconditionally calls `s.rStdout.Close()`, but `rStdout` is only populated by the `/usr/libexec/sftp-server`-fallback path (`startSftpClientWithCustomPath`); on the normal success path (`sftp.NewClient(s.client)`), `rStdout` stays `nil`, so `close()` dereferences a nil pointer and panics with SIGSEGV. Today's stack trace (`main.(*eveSSHClient).close` → `ssh-client.go:152` → `sshRun.end` → `main.go:375`) is byte-for-byte identical to last night's. This file hasn't been touched since 2024-09-25, confirming it's a pure host-side, structural bug unrelated to any device/SDN state and unrelated to this run's recent commits (yetus/buf/linuxkit CI changes). Per `live-ledger.md`, this exact same test/failure/stack trace already occurred in run #35 (2026-11-21) and was root-caused there identically — so this is a known, recurring issue dating back to at least last night's run, not a new one.

### TestControllerFaultsSuite: failure analysis

#### TestInfoRetriedAfterLostController

##### Failure

```
timed out after 5m0.000877908s (excluding download) waiting for app "a2ead24d-36c2-41ba-a934-60df620b7032" (reported-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live evidence shows this is the same host-CPU-oversubscription pattern that has repeatedly caused `CREATING_VOLUME` timeouts in this environment. Two compounding delays ate the 5‑minute budget for `reported-app`: (1) a boot-time networking race — `volumemgr` logged `Found error in content tree reported-app-image attached to volume reported-app-root: No IP management port addresses with cost <= 0` from 06:45:52 until it self-cleared at 06:47:33, pushing the image resolve/download to only finish at 06:48:06; and (2) `UnpackClientImage` for the ~56MB `evetest-ubuntu-ctr` image then started at 06:48:07.309 and was *still running* as of my live check at 06:52:04 (~4m57s and counting) — consistent with severe CPU starvation: the guest reports `nproc=1` with load average 2.5–3.1, while the underlying host itself has only 2 physical CPUs (load average 0.03–0.8, so the overload is specifically inside the guest/device VM, not the host).

This exact failure signature (`reported-app` stuck in `CREATING_VOLUME` for >5m in `TestControllerFaultsSuite`) is already in the ledger for run #30 (2026-11-20), under a different subtest (`TestInfoDroppedOnRejectionKeepsDeviceReporting`) but the identical app name, identical error message, and identical root cause (CPU-oversubscribed unpack stall). The broader class — container-image unpacks stalling past the fixed 5‑minute `CREATING_VOLUME` timeout under host/device CPU oversubscription — is a long-standing, heavily recurring issue, documented across both prior nightly runs in the ledger (31 separate `CREATING_VOLUME` mentions) hitting many different suites/tests. So this is a known, recurring infrastructure issue (since at least 2026-11-20), now manifesting in a new subtest of `TestControllerFaultsSuite`, not a new product bug.

No PR diff was provided for this investigation.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000152305s (excluding download) waiting for app "7bc8b5e1-359e-4eeb-81b0-a6f436911c3d" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms this is a genuine, still-in-progress slow volume unpack, not a hang: `evetest eve logs` shows `volumemgr` started `CreateVolume(14809a8f-...)`/`UnpackClientImage` for `acl-app-1`'s root volume at 05:50:40.367, and as of now (05:56+, over 5.5 minutes later) there is still no `createContainerVolume ... DONE` and `FileLocation` is still empty — i.e. the unpack is still running, just very slowly. `vmstat` on the device shows a process perpetually blocked on I/O (`b=1`, `wa`≈23-31%) while `nproc` reports only 1 vCPU visible to the guest against a device configured for 4 vCPUs, and `/proc/diskstats` shows heavy accumulated write time on `vda9` (persist) — the same CPU/disk-oversubscription signature documented repeatedly in the ledger.

This is a known, recurring issue: `live-ledger.md` records the identical `CREATING_VOLUME`→timeout pattern five times in the 2026-11-20 (run #30) nightly, and it already hit `TestLPSSuite` twice in the very next night's run (2026-11-21, run #35, `TestProfile` and `TestAppLocalInfo`) via `live-investigation.md`'s own analysis. This is simply the same host-resource-oversubscription issue recurring again tonight, now in `TestSwitchNetworkInstanceSuite`. It does not share a root cause with any other failure in tonight's run — the three earlier tests in this suite (`TestSwitchNI`, `TestAirGapSwitchNI`, `TestSwitchNetInstanceACLs`) all passed, and this is the first failure recorded in `gotest.json` so far tonight.

No PR diff was given for this investigation, so no RELATED line.
#### TestAccessVLANs

##### Failure

```

Told to stop trying after 20.295s.
Stop waiting for: NI is ONLINE
Network instance is in error state
networkID:"25633e44-c968-482b-a026-47eda215b684"  networkVersion:"1"  instType:1  displayname:"vlan-switch"  bridgeNum:1  networkErr:{description:"failed to select ports for network instance 25633e44-c968-482b-a026-47eda215b684: no port is matching label 'switch-ports'"  timestamp:{seconds:1795327883  nanos:230096654}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500
```

##### Claude's conclusion

###### Root cause

Live inspection confirms this is a transient, self-healing NIM/zedrouter port-selection race on a freshly-booted device, not a real configuration problem. `evetest eve logs` shows the device rebooted for this test (`Ignore any saved config due to boot reason BootReasonFirst` at 06:11:09), came up on the fallback `lastresort` DPC (bare `eth0/eth1`, no shared labels), and only inserted/promoted the real `zedagent` DPC (which carries `SharedLabels:[switch-ports]` on eth1-eth3) at 06:11:21.778 — triggering a DHCP release/renew + reconciliation cycle on all 4 ports. zedrouter tried to resolve the `vlan-switch` NI's `Port: "switch-ports"` label at 06:11:23.230 and again at 06:11:50.944, both times logging `no port is matching label 'switch-ports'` before the reconciliation finished reporting the new `DeviceNetworkStatus`. The test's fail-fast wait only allowed 20.295s and gave up at 06:11:41, but `evetest eve ni-info vlan-switch` right now shows the NI fully recovered on its own shortly after — `state:ZNETINST_STATE_ONLINE` with `ports: ethernet1, ethernet2, ethernet3` correctly assigned — confirming this was transient, not persistent misconfiguration.

This is the same general race class investigated earlier (per `live-investigation.md`, for a different test in this run, `TestSwitchNetInstanceACLsWithFlowLog`'s volume-creation timeout — unrelated root cause there) is **not** the same bug; however, this failure *does* share its root cause with the `no port is matching label` boot-time DPC-promotion race documented in last night's (2026-11-21, run #35) `TestAppRoutingSuite` investigation for `TestApplicationGateway`/`ni-eth0` — same mechanism (lastresort→zedagent DPC promotion racing a fail-fast NI-error wait), just triggered here by a `SharedLabel` (`switch-ports`) rather than a `LogicalLabel` (`ethernet0`). Per `live-ledger.md`, neither this exact test (`TestAccessVLANs`) nor this specific `no port is matching label` signature for `TestSwitchNetworkInstanceSuite` has been recorded before — this is the first occurrence for this suite, though it's a recurrence of the broader known race class.

## [2026-11-21 -- 0.0.0-13.4-stable-9ab05f5f (run #35)](https://github.com/lf-edge/eve/actions/runs/44868748877)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/35/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 2.074s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"eba401a0-bcc0-4404-8d85-b7e93fb8a88c"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"ethernet0"  ports:"ethernet0"  ports:"ethernet1"  ports:"ethernet2"  ports:"ethernet3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByAppUUID:"b8937b3e-ae89-4af8-9dc0-d03a09fdb2a6"  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByAppUUID:"b8937b3e-ae89-4af8-9dc0-d03a09fdb2a6"  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByAppUUID:"b8937b3e-ae89-4af8-9dc0-d03a09fdb2a6"  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByAppUUID:"b8937b3e-ae89-4af8-9dc0-d03a09fdb2a6"  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795241406  nanos:111142233}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"10.40.40.1"  port:"ethernet3"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"ethernet2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.28.20.1"  port:"ethernet1"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"ethernet0"}  ip_routes:{destination_network:"10.40.40.0/24"  port:"ethernet3"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"ethernet0"}  ip_routes:{destination_network:"172.28.20.0/24"  port:"ethernet1"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"ethernet2"}
```

##### Claude's conclusion

This fully confirms the root cause: the NI went ERROR → ONLINE moments later and has stayed ONLINE ever since (both static routes correctly resolved to ethernet0, and the app's VIF got an IP) — exactly the kind of transient settle-down race the test harness itself documents.

###### Root cause

`TestLocalNIWithMultiplePorts` (`evetest/tests/networking/routing_test.go:666`) waits for the NI's static routes (keyed by the `ethernet0` shared labels `"internet"`/`"httpserver"`, visible in `evetest eve config`'s `systemAdapterList`) to resolve, but it uses `.StopIf(niHasError)` (`helpers_test.go:33`), which aborts the wait the instant the NI reports `ZNETINST_STATE_ERROR` — it bailed after only 2.074s. Live data confirms this was a transient, self-healing race: `gotest.json` shows the NI going `INIT → ERROR` at 06:10:06.545 with exactly the two static routes (`port=internet`, `port=httpserver`) not yet resolved to a port, then `ERROR → ONLINE` ~1.2s later at 06:10:07.784, and `evetest eve ni-info` right now shows the NI has been `ZNETINST_STATE_ONLINE` with both static routes correctly pinned to `ethernet0` and the app VIF already has an IP — i.e. it fully recovered on its own well within the NI's actual 3-minute budget.

Notably, `netinst_test.go` (lines 48, 164, 564) explicitly documents this exact race ("zedrouter/NIM races can briefly flag NI as errored before settling — the eventual ONLINE is what matters") and deliberately omits `StopIf(niHasError)` for its analogous initial-NI-online check, while `routing_test.go`'s `TestLocalNIWithMultiplePorts` does use it here. This looks like a test-harness bug (overly strict fail-fast in this one wait) rather than a product bug, and not something this run's own recent commits (yetus/buf/linuxkit CI changes) plausibly caused. This failure/test doesn't appear in the ledger's one prior recorded night (2026-11-20, run #30), so it isn't a previously-known recurring issue — this is the first recorded occurrence.
#### TestApplicationGateway

##### Failure

```

Told to stop trying after 17.160s.
Stop waiting for: ni-eth0 is ONLINE
Network instance is in error state
networkID:"79435cba-a43f-439c-b016-29ee9f34ab5e"  networkVersion:"1"  instType:2  displayname:"ni-eth0"  bridgeNum:1  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"failed to select ports for network instance 79435cba-a43f-439c-b016-29ee9f34ab5e: no port is matching label 'ethernet0'"  timestamp:{seconds:1795241959  nanos:505336064}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500
```

##### Claude's conclusion

Not a known/recurring issue in the ledger either.

###### Root cause

`TestApplicationGateway` (`evetest/tests/networking/routing_test.go:928`) creates `ni-eth0` with `Port: "ethernet0"` right after `ApplyConfig`, but `.StopIf(niHasError)`-style fail-fast waits (per `evetest status`'s "Told to stop trying after 17.160s") abort as soon as zedrouter reports the NI errored. Live EVE logs show this is exactly a boot-time DPC race: at device boot NIM starts on the fallback `lastresort` DPC (bare ifnames `eth0`/`eth1`), and only inserts/activates the real `zedagent` DPC (which carries the logical labels `ethernet0`→`eth0`, `ethernet1`→`eth1`) once DHCP/ping verification succeeds. The `zedagent` DPC was inserted at 06:19:16.993 but was still `CurrentIndex:1` (not yet promoted) when zedrouter tried to resolve the NI's port label at 06:19:19.505 and 06:19:21.116, logging `failed to select ports for network instance ...: no port is matching label 'ethernet0'`/`'ethernet1'` for both `ni-eth0` and the app-gw switch NI. The device fully recovered on its own: `ni-eth0` is now `ZNETINST_STATE_ONLINE` with its route correctly pinned to `ethernet0`, confirming this was transient and self-healing, not a persistent misconfiguration.

This is the same class of race documented and already investigated in this run's `TestLocalNIWithMultiplePorts` failure (`live-investigation.md`) — a NIM/zedrouter port-selection race that briefly errors an NI before it settles — though the specific trigger here (boot-time DPC promotion from `lastresort` to `zedagent`) is a different facet of that same general "transient NI-error-before-settling" class rather than the identical code path (that one was a static-route port-matching race post-config-change, this one is first-boot DPC-switch timing). Neither this test/failure nor this `no port is matching label` error appears anywhere in `live-ledger.md`, so it is not a previously recorded/recurring issue — this is the first occurrence.

### TestAppsSuite: failure analysis

#### TestVGAPassthroughNoHostAccess

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x1b5e6f4d4a00>: 
    bpftrace-compiler failed: exit status 2; its last output:
    2026/11/21 06:36:31 found compiled script in cache ...
    2026/11/21 06:36:31 Running bpftrace ...
    2026/11/21 06:36:31 Running bpftrace program
    panic: runtime error: invalid memory address or nil pointer dereference
    [signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]
    
    goroutine 1 [running]:
    main.(*eveSSHClient).close(0x126897637590)
    	/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b
    main.(*sshRun).end(0x1268975e87f0?)
    	/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16
    main.newRunSSHCmd.func1(0x126897598e00?, {0x12689762c240, 0x2, 0x111f88e?})
    	/eve-tools/bpftrace-compiler/main.go:375 +0x1f8
    github.com/spf13/cobra.(*Command).execute(0x12689765c608, {0x12689762c1e0, 0x6, 0x6})
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b
    github.com/spf13/cobra.(*Command).ExecuteC(0x12689765c008)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f
    github.com/spf13/cobra.(*Command).Execute(...)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039
    main.main()
    	/eve-tools/bpftrace-compiler/main.go:138 +0x633
    {
        msg: "bpftrace-compiler failed: exit status 2; its last output:\n2026/11/21 06:36:31 found compiled script in cache ...\n2026/11/21 06:36:31 Running bpftrace ...\n2026/11/21 06:36:31 Running bpftrace program\npanic: runtime error: invalid memory address or nil pointer dereference\n[signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]\n\ngoroutine 1 [running]:\nmain.(*eveSSHClient).close(0x126897637590)\n\t/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b\nmain.(*sshRun).end(0x1268975e87f0?)\n\t/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16\nmain.newRunSSHCmd.func1(0x126897598e00?, {0x12689762c240, 0x2, 0x111f88e?})\n\t/eve-tools/bpftrace-compiler/main.go:375 +0x1f8\ngithub.com/spf13/cobra.(*Command).execute(0x12689765c608, {0x12689762c1e0, 0x6, 0x6})\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b\ngithub.com/spf13/cobra.(*Command).ExecuteC(0x12689765c008)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f\ngithub.com/spf13/cobra.(*Command).Execute(...)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039\nmain.main()\n\t/eve-tools/bpftrace-compiler/main.go:138 +0x633",
        err: <*exec.ExitError | 0x1b5e6f4d4940>{
            ProcessState: {
                pid: 146,
                status: 512,
                rusage: {
                    Utime: {Sec: 0, Usec: 29883},
                    Stime: {Sec: 0, Usec: 3448},
                    Maxrss: 96420,
                    Ixrss: 0,
                    Idrss: 0,
                    Isrss: 0,
                    Minflt: 1953,
                    Majflt: 0,
                    Nswap: 0,
                    Inblock: 216,
                    Oublock: 56,
                    Msgsnd: 0,
                    Msgrcv: 0,
                    Nsignals: 0,
                    Nvcsw: 711,
                    Nivcsw: 95,
                },
            },
            Stderr: nil,
        },
    }
occurred
```

##### Claude's conclusion

This confirms the exact bug: `close()` unconditionally calls `s.rStdout.Close()`, but `rStdout` is only ever set in `startSftpClientWithCustomPath` — when `startSftpClient()` (using `sftp.NewClient(s.client)`) succeeds, which is the normal/common path, `rStdout` stays nil, so `close()` segfaults on every such run.

**Root cause:** This is a pure host-side bug in `eve-tools/bpftrace-compiler/ssh-client.go:152`, not a live EVE device/SDN issue — `eveSSHClient.close()` unconditionally calls `s.rStdout.Close()`, but `rStdout` is only populated by the `/usr/libexec/sftp-server` fallback path (`startSftpClientWithCustomPath`); on the normal success path (`sftp.NewClient(s.client)`, used here per the log's "Running bpftrace program" with no error before the crash), `rStdout` is left nil, causing the panic/SIGSEGV seen in today's stack trace.

This is a known, recurring issue: the identical failure (same test, same stack trace at `ssh-client.go:152`) was already investigated and fully root-caused in last night's run (2026-11-20, run #30), where it was determined to be structural and unconditional on the success path — meaning it should reproduce on essentially every invocation of `bpftrace-compiler` that doesn't hit the sftp-server fallback, and indeed it has recurred again tonight. It shares no root cause with other failures in tonight's run (those are device-side `CREATING_VOLUME`/unpack-hang issues); this one never touches the live EVE device at all, since the crash happens entirely in the host-side `bpftrace-compiler` helper after the bpftrace program already ran to completion.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

Live evidence shows this is a subscription race in the test itself, not flaky infrastructure. `device.ApplyConfig(devConfig, true, true)` (`evetest/tests/networking/dns_test.go:218`) blocks until the device has fetched *and confirmed* the new DNS config, and only after that returns does the test call `device.WatchDeviceInfo()` (line 233) to start watching for `ZInfoDevice` updates. `WatchDeviceInfo` uses `AdamClient.SubscribeToDeviceInfoMsgs` (`evetest/controller/adam.go:1634`), whose doc explicitly says "only messages Adam receives *after* this method returns are delivered" — unlike the `...WithLatest` variant. The live `evetest eve info` history (38 snapshots) shows the device applied the new per-port DNS config and reported the fully correct end state (eth0/eth1/eth2 errors cleared, eth3 retaining the expected `no DNS server available` error) at `lastSucceeded:1795238362` (05:19:22 UTC) — essentially the same instant as the `config-applied` checkpoint logged at 05:19:24 — and then **never sent another `ZInfoDevice` update** for the rest of the run (current time is ~05:27+, long past the 420s/7-minute `phase1Timeout`). That one qualifying message was almost certainly consumed by `ApplyConfig`'s own "wait until confirmed" check and was already gone from Adam's live stream by the time `WatchDeviceInfo()` subscribed a few lines later, so `Eventually(devUpdates, …)` never received anything on the channel at all — exactly matching the Gomega error "`ReceiveMatcher's channel must receive something`".

This does not share a root cause with any other failure in this run (`TestDHCPIPv4Only` and `TestStaticIPv4Only` both passed earlier in the suite). It's also not a recurring issue per `live-ledger.md` — that file's only existing section (nightly run #30, 2026-11-20) contains no mention of `TestDeviceConnectivitySuite` or `TestDNSFunctionality` at all, so this is the first recorded occurrence of this specific failure.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3f4562194150
to receive something.
```

##### Claude's conclusion

###### Root cause

Live evidence shows the controller actually received traffic from **two different source IPs** around this failure: `10.60.10.104` (EVE's own eth0, which still picked up a direct DHCP lease on the wan-network despite being reconfigured to `PhyIoUsageShared`) through 05:54:41, then a gap, then `10.60.10.150` (the gateway app's NATed WAN VIF — the *intended* path) only starting at 05:58:51 (`adam-stdout:1392-1422`). This means the earlier "mgmt-via-app-active" checkpoint (`routing_test.go:1739` calls the same `waitForFreshInfo` helper used at `routing_test.go:1717-1739`) was actually satisfied by EVE's stale pre-migration fallback DPC talking to the controller *directly* over eth0 — not via the app/NAT as the test believes — exactly the "doomed fallback attempt" race the test's own comments (`routing_test.go:1453-1454`, `1497-1519`) acknowledge but under-budget for. When phase 5's firewall rules were applied at 05:54:41 (only allowing source `10.60.10.150`), that masking fallback path on `10.60.10.104` got dropped, and NIM/zedagent took until 05:58:51 (~4m10s) to actually fail that DPC and switch to the genuine app-routed one — well past the 180s `infoTimeout` budgeted for the "firewall restricted, check 1/2" wait, producing the observed timeout.

This is a distinct mechanism from the `TestDNSFunctionality` failure already investigated earlier in this run (that was a `WatchDeviceInfo` subscribe-after-send race on `ZInfoDevice`; this one is a DPC-fallback timing race affecting `WatchDeviceMetrics`), so they do **not** share a root cause. Per `live-ledger.md`, there is no prior mention of `TestDeviceConnectivitySuite` or `TestMgmtTrafficRoutedViaApp`, so this is the first recorded occurrence of this specific failure — not a known recurring issue.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 5m0.000182017s (excluding download) waiting for app "9584d470-f9d5-49fc-b300-e5fa9fbe6747" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

The ledger only covers one prior night (2026-11-20, run #30), so this pattern is "known" since at least then, but I can't confirm earlier history beyond that.

No PR diff was provided for this investigation, so I'll give the root-cause summary without a RELATED line.

###### Root cause

Live inspection confirms `lps-app`'s volume (`11d000d6-...`) entered `CREATING_VOLUME` at 06:13:08, with `volumemgr.CreateVolume` firing at 06:13:09.962 and not completing (`createContainerVolume ... DONE`) until 06:15:42.119 — a ~2m32s unpack that pushed the app past the 5-minute (excluding-download) deadline, which fired at 06:15:27, by only ~15 seconds. Device logs show this unpack running concurrently with at least three other volumes (`app-profile-1`, `app-profile-2`, and an `ubuntu-ctr` volume) that were also mid-`CreateVolume` in the same window and didn't finish until 06:16:39–06:16:41, i.e. multiple container-image unpacks were competing for CPU simultaneously. The device is configured with 4 vCPUs while the underlying physical host has only 2 cores (`nproc`), and the device itself showed load average 6.23 right after boot — matching the CPU-oversubscription signature. Despite the test failure, `lps-app` actually did progress and reach `RUNNING` shortly after (bootTime ~06:15:47, confirmed via live `app-info`), confirming this was a slow-but-completing unpack, not a true hang. This is the same recurring root cause documented five times in last night's ledger (2026-11-20, run #30 — `TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, `TestFlowLog`, and a fifth `app1` case): host-resource oversubscription causing concurrent container-image unpacks to occasionally exceed the test's fixed 5-minute `CREATING_VOLUME`/RUNNING timeout. This is the first time it's been seen specifically in `TestLPSSuite/TestProfile`, but it's the same known, recurring infrastructure-level issue, not a new bug.
#### TestAppLocalInfo

##### Failure

```
timed out after 5m0.000181993s (excluding download) waiting for app "fd48c0ce-c6d3-41d1-97e3-b9386ce5a2bb" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms this is the same slow-unpack-under-CPU-oversubscription pattern already seen earlier in this very run. Device logs show `lps-app`'s volume (`2a9acfa4-19f4-4cba-bf74-93f99a4a6d65`) started `CreateVolume` (containerhandler.go:49) at 06:33:29.065 and didn't log `createContainerVolume(...) DONE` until 06:38:34.764 — a ~5m05s container-image unpack that ran past the 5-minute (download-excluded) deadline, which fired at 06:37:48, by less than a minute. `evetest eve app-info` confirms the app actually completed shortly after: it progressed INSTALLED → BOOTING → RUNNING with `bootTime` at 06:38:37, i.e. it wasn't a true hang, just a near-miss. The device is configured for 4 vCPUs but `evetest eve ssh "nproc"` shows the underlying host has only 1-2 physical cores (`nproc`=1 in the guest, host `nproc`=2), with load average 3.69/3.22/1.67 observed live — the same CPU-oversubscription signature as before.

This shares the exact same root cause as this run's earlier `TestProfile` failure recorded in `live-investigation.md` (same signature: fully-downloaded content stuck in `CREATING_VOLUME`, unpack finishing seconds-to-a-minute after the timeout). It's also the same known, recurring issue documented repeatedly in `live-ledger.md` for the 2026-11-20 (run #30) nightly, where it hit `TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, `TestFlowLog`, and an `app1` case five times — host-resource oversubscription causing concurrent/slow container-image unpacks to occasionally exceed the fixed 5-minute `CREATING_VOLUME` timeout. This is the first time it's hit `TestLPSSuite` specifically (now twice in this run alone), but it's the same long-standing infrastructure issue, not a new bug.
#### TestDevLocalInfo

##### Failure

```
timed out after 5m0.001029023s (excluding download) waiting for app "b91db489-8cb1-4379-b6f1-ca913955dd91" (lps-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

Live inspection shows `lps-app`'s volume (`fd242cf5-faa8-49d9-a3e4-64a6f0549c26`) entered `CreateVolume`/`UnpackClientImage` at 06:49:19.891, and device logs have logged **nothing further** about it since — no completion, no error — for 4+ minutes and counting (current device time ~06:53:55). Live `ctr -n eve-user-apps snapshots ls` confirms the corresponding snapshot (`extract-963953409-SVtD`, parent `sha256:369ede38...`) is still stuck in `Active` (uncommitted) state, while the device itself is essentially idle (`top` shows ~0% CPU, 1 running task, load average decaying to 1.2) with no tar/extract process running — i.e. the unpack goroutine is hung, not merely slow, since a real in-progress unpack would show CPU activity and log progress.

This is the same failure signature already identified twice in last night's ledger (2026-11-20, run #30): `TestPurgeNeverActivatedApp` and `TestAppRestart` both showed content fully downloaded/verified but the volume wedged in `CREATING_VOLUME` with an `UnpackClientImage`/`CreateVolume` call that fires once and never returns, leaving a dangling `Active` containerd snapshot — a containerd unpack/snapshot-commit hang, distinct from the CPU-oversubscription "slow but completing" pattern seen elsewhere in *this* run (`TestProfile`, `TestAppLocalInfo`, recorded in this run's `live-investigation.md`). So this is a known, recurring issue dating back to at least 2026-11-20, and it's the hang variant rather than the oversubscription-slowness variant — not a new bug, but also not the same root cause as the other two failures already logged in this run.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLimitedIPSpace

##### Failure

```
timed out after 5m0.001071589s (excluding download) waiting for app "5f3920fb-1210-4799-950d-b0ccbad1ef03" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

###### Root cause

`TestLimitedIPSpace`'s app1 (`5f3920fb-...`) got stuck in `CREATING_VOLUME` because its container-image unpack is progressing far slower than the test's 5-minute budget. Live logs show `volumemgr.CreateVolume`/`containerd.UnpackClientImage` started at 06:17:07 for the `evetest-ubuntu-ctr` image; by the time of the timeout (06:21:31) and after, the containerd-user snapshot `extract-193683816-293G` was still `Active` (uncommitted), but its on-disk layer directories show progress (layer `19` created at 06:17, layer `20` appearing at 06:21) — i.e. this is a genuinely slow-but-still-working unpack, not a dead hang. The EVE device VM itself only has 1 vCPU available at the hypervisor (`nproc` → 1) while reporting `ncpu:4` in its config, and `uptime` shows a load average of ~3.0–3.6 on that single core — severe CPU oversubscription that is starving the unpack of CPU time.

This is the same signature already recorded in this run's ledger from 2026-11-20 (run #30): `TestLimitedIPSpace`, `TestLocalNI`, `TestMoveAppBetweenNIs`, and `TestFlowLog` all failed with apps stuck in `CREATING_VOLUME` due to host CPU oversubscription slowing concurrent container-image unpacks past the fixed test timeout (and `TestLotsOfApps` in the same ledger entry diagnosed the identical single-vCPU/oversubscribed-host condition directly). So this is a known, recurring issue dating back to at least 2026-11-20, not a new failure — today's occurrence matches that pattern exactly rather than being an independent bug.
#### TestFlowLog

##### Failure

```
timed out after 5m0.001027364s (excluding download) waiting for app "ac581827-bd7f-43d5-a74b-fea8742ee3f0" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`flowlog-test-app`'s content tree (`d9a16180-…`) never advanced past `RESOLVING_TAG`. Live inspection shows `downloader` received the `ResolveConfig` for `lfedge/evetest-ubuntu-ctr:1.0` at 06:29:01.612, logged `oci syncOp for dpath:<>, ... downloadURL: <192.168.170.2:5000>, ifname: eth0, ipSrc: 172.20.20.123` — and then logged nothing further for that request for the rest of the 5-minute window (only unrelated metric/watchdog ticks continued). The device itself was healthy (`load average 0.18–0.76` on a single reported vCPU, zedbox alive, pubsub responsive), and by the time I checked post-failure the registry at `192.168.170.2:5000` was fully reachable and serving the `1.0` tag fine — so this is a transient hang/stall in the OCI-registry metadata-resolve call itself, not a dead device or missing image.

Critically, the downloader's own stall-detector (`awaitResponse`/`postWithRetry` in `pkg/pillar/cmd/downloader/download.go`) only fires after `maxStalledTime`, which defaults to **600s (10 min)** — twice the test's fixed 5-minute timeout. So even a legitimate, self-recovering stall in that OCI fetch can never be caught and retried before the test gives up, guaranteeing a failure whenever this resolve call stalls at all.

This is a different hang point (`RESOLVING_TAG`/tag-resolve) than the three earlier failures already investigated in this run (`TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`), which all got stuck in `CREATING_VOLUME` due to host CPU oversubscription slowing containerd image unpacks. It's plausible this shares the same underlying host-resource-contention environment (same shared/oversubscribed host), but the specific stuck step and code path (network-bound OCI tag resolution vs. CPU-bound unpack) is distinct, so I can't confirm it's the identical root cause — only that it belongs to the same broader class of "async image-pull step silently outlasts the test's 5-minute timeout" issues already recurring in this run. I found no prior ledger entry for a `RESOLVING_TAG`-stuck timeout specifically, so this exact failure mode does not appear to be previously recorded/known.

## [2026-11-20 -- 0.0.0-13.4-stable-4fdd8676 (run #30)](https://github.com/lf-edge/eve/actions/runs/44772354735)

[Full report](https://lf-edge.github.io/eve/test/13.4-stable/runs/30/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: eth1 is reported as an unused assignable adapter with a MAC address
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7816  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"HTE9VV91"  UUID:"Not Settable"  biosVendor:"EFI Development Kit II / OVMF"  biosVersion:"0.0.0"  biosReleaseDate:"02/06/2015"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795192041  nanos:223831990}}  localName:"eth0"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usage:PhyIoUsageDedicated}  dns:{DNSservers:"10.16.16.25:53"}  storageList:{mountPath:"/hostfs"  total:266}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd4"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd9"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{device:"nbd3"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{device:"nbd0"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd8"}  storageList:{mountPath:"/"  total:3908}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd13"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/config"  total:1}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  bootTime:{seconds:1795191884}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-13.4-stable-4fdd8676-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"2f4be649-b5d0-4c0f-b2e5-7ca37810286e"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-20T16:25:10.12053589Z"  lastRebootTime:{seconds:1795191910  nanos:120535890}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795191997  nanos:714422135}  lastSucceeded:{seconds:1795192041  nanos:223879211}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  free:true  dhcpType:4  subnet:"172.20.20.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.20.20.123"  defaultRouters:"172.20.20.1"  dns:{DNSservers:"10.16.16.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795192041  nanos:223831990}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"63e06d50-b338-4c51-8f95-cc78d2f2f257"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795191983  nanos:243280146}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\xf1\xcd\xce<nԬb\xf6\x8c%X\xed\xf6\x88T\x85\x88\xad)\xcc$\x8dO\xb4\t\xaf}\x06C\xf2,"  sha_tls_root_ca:"\xf1\xcd\xce<nԬb\xf6\x8c%X\xed\xf6\x88T\x85\x88\xad)\xcc$\x8dO\xb4\t\xaf}\x06C\xf2,"}  configItemStatus:{configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  maintenance_mode_reasons:MAINTENANCE_MODE_REASON_NONE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_ADAPTER_USER_LABELS  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

The test waits for `ethernet1` (eth1) to show up as an unused assignable adapter *with* a MAC address, but it never does — confirmed live via `evetest eve info`, where every `ZInfoDevice` sample (including the latest) shows `assignableAdapters:{...name:"ethernet1"...usage:PhyIoUsageDedicated}` with no `ioAddressList` entry at all, while `ethernet0` always carries its MAC.

Device logs explain why: at 16:26:40.337 `domainmgr`'s one-time `checkAndFillIoBundle(1 eth1 ethernet1)` call hit `error|domainmgr| Can't find ifname eth1` and logged `found macaddr ` (empty), because at that exact instant NIM was mid-teardown of eth1's earlier DHCP/uplink config and the kernel had the interface temporarily named `keth1` (kernel/NIM logs show `virtio_net virtio1 eth1: renamed from keth1` only 90ms later, at 16:26:40.427). This is a race between NIM reconfiguring eth1 from an uplink-style port to a dedicated/passthrough port and domainmgr's IO-bundle MAC lookup. Critically, `checkAndFillIoBundle` for eth1 is only ever invoked that single time in the whole run — all subsequent bundle updates (`updatePortAndPciBackIoBundle`, repeated "Not assigning eth1 ... due to Testing" lines) reuse the cached bundle with the blank `MacAddr`, so the missing MAC is never backfilled and the 300s test wait times out.

This is a timing/race bug in `pkg/pillar/cmd/domainmgr` (interface-rename race during IO bundle initialization), not something obviously tied to the very recent commits on this branch (`yetus`/`evetest` CI and backport changes) — no evidence in the logs points at those. I don't see any earlier failure in this run to compare against, and no ledger/known-issues file exists in this repo that I could check for recurrence history, so I can't say how long this has been happening.

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.001s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"7f81f149-15be-4816-8e9d-ccda1d701a54" appVersion:"1" AppName:"bad-image-app" state:CREATING_VOLUME volumeRefs:"c81e9c79-c362-45e1-bb92-5185b6ade0d2"
```

##### Claude's conclusion

No PR diff was given in this task, so I have no ledger/known-issues source to check beyond the repo itself, and I found none there.

**Root cause:** The app got stuck in `CREATING_VOLUME`, and live inspection shows why: volumemgr's `CreateVolume` kicked off at 16:33:59.856 and logged `UnpackClientImage` for the content (`f44d05fd...-library/nginx@sha256:af61f605a0...`) — and that call never returns or logs again afterwards. On the device, the actual tar extraction into the overlayfs snapshot completed almost instantly (`/persist/vault/.../snapshots/1/fs` holds the full ~66.5 MB image, last modified 16:35), but the containerd snapshot itself is still left in `Active` (uncommitted) state over 5 minutes later, and zedbox is idle/sleeping rather than spinning, with no tar/extract process running — i.e. the unpack goroutine is hung after the data was written but before committing/returning, rather than legitimately still working. This is an environment/containerd-unpack hang, not the purge-logic bug the test targets (the purge itself was applied correctly and progressed the app through RESOLVING_TAG → DOWNLOAD_STARTED → LOADING → DELIVERED → CREATING_VOLUME as expected).

This is the only failure in this run (no earlier failures to compare against), and I found no ledger or known-issues record in the repository to check against, so I can't say whether it's recurring — it would be worth checking with whoever tracks flaky/known CI issues outside this repo.
#### TestAppRestart

##### Failure

```
timed out after 5m0.000149609s (excluding download) waiting for app "2706a59f-e622-43dd-b17f-2556d5d6c61d" (restarted-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** The app got stuck in `CREATING_VOLUME` and never progressed. Live inspection confirms the same hang pattern: `volumemgr`'s `volumeHandlerContainer.CreateVolume` fired once for volume `0a616f4e-...` (containerhandler.go:49, at 17:43:20.503) and never logged again — no completion, no error — while `doUpdateVol` kept polling and finding no `VolumeWorkResult` for 5+ minutes. On the containerd-user instance, the corresponding snapshot (`extract-760242347-odQ4`, parent `sha256:6078cde5...`) is still left in `Active` (uncommitted) state, i.e. the unpack/extract goroutine inside volumemgr is hung and never commits or returns, even though content download/verification (ContentTreeStatus) completed fully (state LOADED, 100%). zedbox is otherwise alive and responsive (ssh, pubsub, metrics all working), so this is an unpack/snapshotter hang specifically, not a general zedbox stall.

This matches the earlier `TestPurgeNeverActivatedApp` failure in this same run almost exactly — both show content fully resolved/downloaded but the volume stuck in `CREATING_VOLUME` with an unpack call that starts and silently never returns, leaving a dangling `Active` containerd snapshot. I'm confident this shares the same root cause (a containerd unpack/snapshot-commit hang in this test environment), not two independent bugs.

No PR diff was given for this failure, and I found no ledger/known-issues entry in the repo beyond the earlier investigation recorded in this run's `live-investigation.md`, so I can't say how long this has been recurring outside of this run.
#### TestHaltAfterImmediateDeactivate

##### Failure

```
timed out after 5m0.00037497s (excluding download) waiting for app "7b02e62f-df50-4e5e-89b3-c8b3559c92f7" (halted-app) on device "edge-dev" to reach RUNNING state (last state: INSTALLED)
```

##### Claude's conclusion

**Root cause:** The volume for this app took abnormally long to create — `volumemgr` logs show `CreateVolume(49593d9f...)` starting at 17:59:52.973 but `createContainerVolume(...) DONE` only at 18:04:01.817, i.e. ~4m9s just for the container-image unpack (content download/verify had already finished quickly, reaching `LOADED` at 17:59:51.960). That alone consumed almost the entire 5-minute (download-excluded) budget `WaitUntilAppIsRunning` allows, so domain creation only started at 18:04:17 — 12 seconds after the test had already declared the timeout at 18:04:05 — and `app-info` now shows the app reached `RUNNING` shortly after. It wasn't a true indefinite hang this time, just an extremely slow unpack that ran out the clock.

This is the same underlying issue recorded for this run: both `TestPurgeNeverActivatedApp` and `TestAppRestart` stalled with content fully downloaded/verified but volume creation (containerd unpack) stuck or pathologically slow in `CREATING_VOLUME`. This failure is the same root cause manifesting as a near-miss timeout rather than a permanent hang — the unpack/snapshotter path in this environment is markedly and repeatedly slower (or occasionally frozen) than the test budgets assume.

No PR diff was given, so I can't assess relatedness to any specific code change; I also found no ledger beyond this run's own `live-investigation.md`.
#### TestLotsOfApps

##### Failure

```
timed out after 15m0.000153346s (excluding download) waiting for app "824b3d09-034e-453a-a1a5-8635722625ee" (restarted-app-0) on device "edge-dev" to reach RUNNING state (last state: DELIVERED)
```

##### Claude's conclusion

**Root cause:** This EVE device VM has only **1 vCPU** (`nproc=1`) but a load average of ~10–14 while running the test — it's running `TestLotsOfApps`' 25 concurrently-deployed container apps plus up to 20 simultaneous `containerd` unpack workers (volumemgr's `volumemgr.worker.pool.size` = 20) on a single core. Live logs show the first batch of 20 `CreateVolume(...)` calls all started together at ~18:43:22–27, then **none completed for ~13 minutes** (a flat gap with zero `createContainerVolume(...) DONE` lines until 18:56:42), after which they all finished in rapid succession between 18:56:42–18:57:24 as CPU time finally became available. `restarted-app-0`'s volume (`ee0a909f-...`) was queued behind the saturated 20-worker pool (`AddWorkLoad(...): Would exceed maxWorkers of 20`) and didn't even start creating until 18:56:53 — itself not a hang, finishing in ~28s — but by then the test's 15-minute (download-excluded) budget had already expired. Post-timeout, the app is now progressing normally (`app-info` shows it reached `INSTALLED`, and `pgrep qemu-system` shows apps continuing to come up).

This shares the same underlying environment characteristic as the three earlier failures recorded in `live-investigation.md` for this run (abnormally slow/occasionally-stalled containerd unpack), but the mechanism here is distinct and more fully explained: it's severe single-vCPU CPU starvation under 20+ concurrent unpack workers and ~10 booting VMs, causing the whole worker-pool batch to stall in lockstep for ~13 minutes, rather than one individual goroutine hanging indefinitely. I found no ledger/known-issues record in the repo to check against for recurrence, and no PR diff was given for this task.
#### TestVGAPassthroughNoHostAccess

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x4aaffefb140>: 
    bpftrace-compiler failed: exit status 2; its last output:
    #33 exporting layers
    #33 exporting layers 12.0s done
    #33 exporting manifest sha256:64cf4395203cb067fcc1736055f17bd4ea297e571217c92ac4f1a9d8aec9e593
    #33 exporting manifest sha256:64cf4395203cb067fcc1736055f17bd4ea297e571217c92ac4f1a9d8aec9e593 0.5s done
    #33 exporting config sha256:19d951b016c28f03bdda2ee5f9cbbee338959e03130e2ff3634109e7ecaae071
    #33 exporting config sha256:19d951b016c28f03bdda2ee5f9cbbee338959e03130e2ff3634109e7ecaae071 0.4s done
    #33 exporting attestation manifest sha256:13c393ab037c1089f1b5584ac84150994701229dbc4c8a63ac485a762f12fa20
    #33 exporting attestation manifest sha256:13c393ab037c1089f1b5584ac84150994701229dbc4c8a63ac485a762f12fa20 1.0s done
    #33 exporting manifest list sha256:f7969430395076894361fdb7b0082b1cc93e1d1588b455169cc9ec7a5300f472
    #33 exporting manifest list sha256:f7969430395076894361fdb7b0082b1cc93e1d1588b455169cc9ec7a5300f472 0.4s done
    #33 sending tarball
    #33 sending tarball 1.0s done
    #33 DONE 16.0s
    time="2026-11-20T19:16:57Z" level=info msg="Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc"
    time="2026-11-20T19:16:57Z" level=info msg="Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling"
    time="2026-11-20T19:17:14Z" level=info msg="Add init containers:"
    time="2026-11-20T19:17:14Z" level=info msg="Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d"
    time="2026-11-20T19:17:17Z" level=info msg="Create outputs:"
    time="2026-11-20T19:17:17Z" level=info msg="  /var/tmp/bpftrace-image3470848310/linuxkit-squashfs.img"
    2026/11/20 19:17:44 running ["/usr/bin/qemu-system-x86_64" "-smp" "1" "-nographic" "-m" "256" "-device" "virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67" "-netdev" "user,id=t0" "-kernel" "/var/tmp/bpftrace-image3470848310/linuxkit-kernel" "-hda" "/var/tmp/bpftrace-image3470848310/linuxkit-squashfs.img" "-fsdev" "local,id=dev,path=/var/tmp/bpftrace-9pshare3137124383,security_model=mapped,multidevs=remap" "-device" "virtio-9p-pci,fsdev=dev,mount_tag=9pmount" "-append" "root=/dev/sda units=compile console=null quiet"]
    2026/11/20 19:18:23 Running bpftrace ...
    2026/11/20 19:18:23 Running bpftrace program
    panic: runtime error: invalid memory address or nil pointer dereference
    [signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]
    
    goroutine 1 [running]:
    main.(*eveSSHClient).close(0xa0183d1a780)
    	/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b
    main.(*sshRun).end(0xa0183c3fa30?)
    	/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16
    main.newRunSSHCmd.func1(0xa0183d18d00?, {0xa0183d440c0, 0x2, 0x111f88e?})
    	/eve-tools/bpftrace-compiler/main.go:375 +0x1f8
    github.com/spf13/cobra.(*Command).execute(0xa0183d0e608, {0xa0183d44060, 0x6, 0x6})
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b
    github.com/spf13/cobra.(*Command).ExecuteC(0xa0183d0e008)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f
    github.com/spf13/cobra.(*Command).Execute(...)
    	/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039
    main.main()
    	/eve-tools/bpftrace-compiler/main.go:138 +0x633
    {
        msg: "bpftrace-compiler failed: exit status 2; its last output:\n#33 exporting layers\n#33 exporting layers 12.0s done\n#33 exporting manifest sha256:64cf4395203cb067fcc1736055f17bd4ea297e571217c92ac4f1a9d8aec9e593\n#33 exporting manifest sha256:64cf4395203cb067fcc1736055f17bd4ea297e571217c92ac4f1a9d8aec9e593 0.5s done\n#33 exporting config sha256:19d951b016c28f03bdda2ee5f9cbbee338959e03130e2ff3634109e7ecaae071\n#33 exporting config sha256:19d951b016c28f03bdda2ee5f9cbbee338959e03130e2ff3634109e7ecaae071 0.4s done\n#33 exporting attestation manifest sha256:13c393ab037c1089f1b5584ac84150994701229dbc4c8a63ac485a762f12fa20\n#33 exporting attestation manifest sha256:13c393ab037c1089f1b5584ac84150994701229dbc4c8a63ac485a762f12fa20 1.0s done\n#33 exporting manifest list sha256:f7969430395076894361fdb7b0082b1cc93e1d1588b455169cc9ec7a5300f472\n#33 exporting manifest list sha256:f7969430395076894361fdb7b0082b1cc93e1d1588b455169cc9ec7a5300f472 0.4s done\n#33 sending tarball\n#33 sending tarball 1.0s done\n#33 DONE 16.0s\ntime=\"2026-11-20T19:16:57Z\" level=info msg=\"Extract kernel image: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc\"\ntime=\"2026-11-20T19:16:57Z\" level=info msg=\"Image docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc arch amd64 incomplete or invalid in local cache, error no such reference: docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.1.177-generic-be6047d8fd37-gcc, pulling\"\ntime=\"2026-11-20T19:17:14Z\" level=info msg=\"Add init containers:\"\ntime=\"2026-11-20T19:17:14Z\" level=info msg=\"Process init image: docker.io/linuxkit/root:96bd89e70f2b7f17124313b4ecc9022d\"\ntime=\"2026-11-20T19:17:17Z\" level=info msg=\"Create outputs:\"\ntime=\"2026-11-20T19:17:17Z\" level=info msg=\"  /var/tmp/bpftrace-image3470848310/linuxkit-squashfs.img\"\n2026/11/20 19:17:44 running [\"/usr/bin/qemu-system-x86_64\" \"-smp\" \"1\" \"-nographic\" \"-m\" \"256\" \"-device\" \"virtio-net-pci,netdev=t0,mac=5a:7e:cb:9c:12:67\" \"-netdev\" \"user,id=t0\" \"-kernel\" \"/var/tmp/bpftrace-image3470848310/linuxkit-kernel\" \"-hda\" \"/var/tmp/bpftrace-image3470848310/linuxkit-squashfs.img\" \"-fsdev\" \"local,id=dev,path=/var/tmp/bpftrace-9pshare3137124383,security_model=mapped,multidevs=remap\" \"-device\" \"virtio-9p-pci,fsdev=dev,mount_tag=9pmount\" \"-append\" \"root=/dev/sda units=compile console=null quiet\"]\n2026/11/20 19:18:23 Running bpftrace ...\n2026/11/20 19:18:23 Running bpftrace program\npanic: runtime error: invalid memory address or nil pointer dereference\n[signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0xe169db]\n\ngoroutine 1 [running]:\nmain.(*eveSSHClient).close(0xa0183d1a780)\n\t/eve-tools/bpftrace-compiler/ssh-client.go:152 +0x1b\nmain.(*sshRun).end(0xa0183c3fa30?)\n\t/eve-tools/bpftrace-compiler/sshRun.go:77 +0x16\nmain.newRunSSHCmd.func1(0xa0183d18d00?, {0xa0183d440c0, 0x2, 0x111f88e?})\n\t/eve-tools/bpftrace-compiler/main.go:375 +0x1f8\ngithub.com/spf13/cobra.(*Command).execute(0xa0183d0e608, {0xa0183d44060, 0x6, 0x6})\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:987 +0xb1b\ngithub.com/spf13/cobra.(*Command).ExecuteC(0xa0183d0e008)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1115 +0x44f\ngithub.com/spf13/cobra.(*Command).Execute(...)\n\t/go/pkg/mod/github.com/spf13/cobra@v1.8.0/command.go:1039\nmain.main()\n\t/eve-tools/bpftrace-compiler/main.go:138 +0x633",
        err: <*exec.ExitError | 0x4aaffefb120>{
            ProcessState: {
                pid: 1996,
                status: 512,
                rusage: {
                    Utime: {Sec: 48, Usec: 354315},
                    Stime: {Sec: 7, Usec: 343362},
                    Maxrss: 530840,
                    Ixrss: 0,
                    Idrss: 0,
                    Isrss: 0,
                    Minflt: 306014,
                    Majflt: 435,
                    Nswap: 0,
                    Inblock: 131704,
                    Oublock: 133892...

Gomega truncated this representation as it exceeds 'format.MaxLength'.
Consider having the object provide a custom 'GomegaStringer' representation
or adjust the parameters in Gomega's 'format' package.

Learn more here: https://onsi.github.io/gomega/#adjusting-output

occurred
```

##### Claude's conclusion

This is confirmed to be a pure host-side tooling bug, unrelated to live device state at all.

**Root cause:** `tracer.finish()` invokes `bpftrace-compiler`, which panics with a nil-pointer dereference in `eveSSHClient.close()` at `eve-tools/bpftrace-compiler/ssh-client.go:152` (`s.rStdout.Close()`). `rStdout` is only ever assigned inside `startSftpClientWithCustomPath` (the `/usr/libexec/sftp-server` fallback path); when the normal `sftp.NewClient(s.client)` path succeeds — the common case, and what happened here (the bpftrace program did run to completion per the logs: "Running bpftrace program" with no error before the crash) — `rStdout` is left nil, so the deferred cleanup in `sshRun.end()` always segfaults. This bug has existed unchanged since the tool's initial commit (Aug 16, 2024, `83360eb05`) and is unconditional on the success path, so it will reproduce on essentially every `bpftrace-compiler` invocation that doesn't hit the sftp fallback, not something specific to this test run or device state.

This does **not** share a root cause with the earlier failures recorded in `live-investigation.md` for this run (those were all containerd-unpack hangs/slowness on the EVE device itself in `CREATING_VOLUME`); this one never touches the device under test at all — it's a crash in the host-side `bpftrace-compiler` helper used to build the eBPF tracer for the test's host-access assertions. No ledger of known issues exists in-repo to confirm recurrence, but the bug is clearly structural/long-standing based on the code history, not a flaky one-off.

### TestBootstrapSuite: failure analysis

#### TestBootstrapWithInstaller

##### Failure

```
Failed to setup devices [edge-dev]: rpc error: code = Unknown desc = failed to setup SDN device: failed waiting for VM 112 creation: task failed on Proxmox: unable to create VM 112 - cannot import from 'local:import/ev-sdn-57e48293-0.qcow2' - can't lock file '/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool' - got timeout (task UPID:farfalle:0003E7DE:835EAC66:6B00783E:qmcreate:112:root@pam:)
```

##### Claude's conclusion

###### Root cause

The failure is a Proxmox host-side storage locking issue, not an EVE/evetest code problem. The broker log shows `qmcreate` for the SDN VM (VM 112, disk `ev-sdn-57e48293-0.qcow2`) timed out trying to acquire `/var/lock/pve-manager/pve-storage-farfalle-pve-zfs-pool` on the Proxmox node `farfalle`. This happened at 16:41:46, just 32 seconds after the EVE installer VM (106, `eve-57e48293-edge-dev`) finished provisioning and had its disks reconfigured (16:41:14) — consistent with that disk-import/reconfigure work on the same ZFS-pool storage still holding (or recently having held) the storage lock long enough for the subsequent SDN image import to time out waiting for it.

This does not share a root cause with any other failure in this run: the two earlier subtests in the same suite, `TestBootstrapWithLastResortDisabled` and `TestBootstrapWithLastResortEnabled`, both successfully created and later removed the identically-numbered VM 112 on the same storage without any lock contention, so the problem is intermittent/load-dependent rather than deterministic. There is no known-issues ledger entry for this yet (no `evetest` ledger/memory exists), so this appears to be the first recorded occurrence. By the time of investigation, `evetest status` reports "No EVE devices found" — the harness had already torn down VM 106 and the image directories as part of its failure-path cleanup, so no live EVE/SDN state remains to inspect further.

No PR diff was provided for this run.

### TestControllerFaultsSuite: failure analysis

#### TestInfoDroppedOnRejectionKeepsDeviceReporting

##### Failure

```
timed out after 5m0.00022901s (excluding download) waiting for app "1340d031-143f-4347-926d-050a8c9b3e67" (reported-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

No ledger file found. I have enough evidence now.

###### Root cause

The app never failed — it was slow. Device logs show `reported-app`'s volume entered `CREATING_VOLUME` at 17:30:41.818 and `createContainerVolume(...) DONE` only at 17:36:22.210, a ~5m40s stall extracting a ~150MB container image, with essentially no volumemgr/containerd activity logged in between (just periodic disk-metric ticks). The app then proceeded normally to `RUNNING` by 17:36:41 — about 2 minutes after `WaitUntilAppIsRunning`'s 5-minute timeout had already fired at 17:34:38. The host this EVE device VM runs on has only 2 physical CPUs and 3.8GiB RAM total, while the device itself is configured for 4 vCPUs and 8GiB — a significant overcommit that plausibly explains the container-extraction stall under load. This failure occurred during the test's initial setup/deploy phase (before `app-running` checkpoint, before any controller fault was armed), so it shares no root cause with the earlier `TestInfoRetriedAfterLostController` test in this run, which passed cleanly. I found no known-issues ledger in the available directories to check for recurrence history, and no PR diff was provided for this investigation.

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Told to stop trying after 0.154s.
Stop waiting for: volume is delivered from the container registry
Volume reports an error: Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(427d01a4-bc8c-467d-92c2-6f0aa931a8d9) error: Get(zedagent/DatastoreConfig) unknown key 427d01a4-bc8c-467d-92c2-6f0aa931a8d9
uuid:"20d9c54b-0c78-4fac-9af3-7b82f7870b0a"  displayName:"container-registry-test"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1795195250  nanos:541962410}}  state:RESOLVING_TAG  volumeErr:{description:"Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(427d01a4-bc8c-467d-92c2-6f0aa931a8d9) error: Get(zedagent/DatastoreConfig) unknown key 427d01a4-bc8c-467d-92c2-6f0aa931a8d9"  timestamp:{seconds:1795195250  nanos:554583409}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_CONTENT_TREE  entity_id:"899fa29d-91af-4178-9adf-a40981bf9b13"}  retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

**Root cause:** This is a transient config-propagation race on the device, not a real datastore/volume problem. Device logs show `zedbox` reporting `lookupDatastoreConfig(427d01a4...) unknown key` at `17:20:50.554`/`.558`/`.559`, but 5–9ms later at `.563`–`.564` the device's `downloader` logs `handleDatastoreConfigImpl for 427d01a4... done` / `Processed DatastoreConfig` — i.e. the content-tree resolver ran a few milliseconds before zedagent had finished applying the `DatastoreConfig` it had just received, exactly matching the volume's own `retry_condition:"Will retry when datastore available"`. Corroborating this, `gotest.json` shows the *same* volume UUID (`20d9c54b-...`) subsequently progressing `LOADING -> CREATING_VOLUME -> CREATED_VOLUME` successfully just seconds later (17:20:52–58) — the device self-healed on its own. The test (`datastore_test.go:827`) only waited **0.154s** before treating the first reported volume error as fatal, which is too short a grace period for this known self-recovering ordering race between config distribution and the resolver. The other TestDatastoreSuite subtests (HTTP/HTTPS/SFTP) in this same run passed, so this doesn't share a root cause with an earlier failure in this run, and I found no local ledger of known issues to check for recurrence history.

### TestDiagSuite: failure analysis

#### TestDiagOutput

##### Failure

```
timed out after 5m0.000560642s (excluding download) waiting for app "642e726a-5f75-4229-80fa-47c95ec09eaf" (diag-reader) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Only one failure in this run — no earlier failure to share a root cause with. I have enough evidence now.

###### Root cause

The volume didn't actually get stuck — the live device now shows `VolumeStatus` for `b69b1f63-7369-4b8a-8d58-29f25837fabf` at `State:110 (CREATED_VOLUME)`, `CreateTime:"2026-11-20T17:07:42Z"`, and `app-info` shows the app progressed all the way to `RUNNING`. So volume creation (casting the 56MB encrypted container image into `/persist/vault/...`) simply took from 16:59:58 to 17:07:42 — about 7m44s — well past the test's 5-minute timeout, and then completed successfully with no error ever recorded (`Error:""` throughout).

This points to resource starvation on the runner host rather than a pillar bug: `nproc` on this host is only 2, yet the EVE device alone is configured for 4 vCPUs/8GiB (`evetest status` shows `CPUs: 4, Memory: 8.00 GiB`), and at the time of the test it was sharing those 2 physical cores with the evetest orchestrator, `go test`, the Adam controller, and Docker/containerd (all visible in `ps aux` right now). This kind of CPU oversubscription is known to make vault/LUKS-encrypted volume casting (CPU-heavy crypto + image conversion) unpredictably slow. I checked the recent `volumemgr` worker-pool-refusal fix (`099aad80f`, already present on this branch) which addresses a different bug (a *refused* submission silently wedging the volume forever, state `Preparing`); this device's `SubState` was `PrepareDone` (work was accepted, just slow to finish), so that fix doesn't apply here and there's no sign of the bug it addresses.

I found no ledger file in the accessible directories to check for recurring occurrences, and this run has no earlier failure to compare against. No PR diff was provided for this investigation.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNI

##### Failure

```
timed out after 5m0.00011251s (excluding download) waiting for app "3944da98-b822-41e2-9681-cdce45b1466e" (container-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

Only one test ran in this suite run, so there's no earlier failure in this run to correlate with.

**Likely root cause:** The app's volume creation hung indefinitely inside zedbox's volume manager during image-layer extraction. The device log shows `CreateVolume(f653d9d2...)` fire at 17:00:35.151, followed immediately by `UnpackClientImage: for image ...container-app...` at 17:00:35.155 — and then nothing further for that volume ever appears in any agent's log (no completion, no error, no retry) for the remaining ~4.5 minutes until the test timed out. Live inspection of the device's user-containerd snapshotter confirms this: there's a snapshot `extract-483628160-0mcu` still stuck in `Active` state (never committed) with a matching GC lease created at the same timestamp, i.e. the layer-extraction/unpack operation never finished or errored out. The zedbox process itself is alive and otherwise healthy (goroutines idling normally, other agents like zedagent/NTP are actively logging), disk space is ample, and dmesg shows no I/O errors — so this looks like a logic/deadlock hang specifically in the containerd unpack path rather than resource exhaustion or a crash. I found no record of this matching a known/recurring issue in available memory, so I can't say whether it has occurred before.
#### TestMoveAppBetweenNIs

##### Failure

```
timed out after 5m0.000294686s (excluding download) waiting for app "98f0086f-19be-413a-a9df-b65a18a537fb" (ping1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** This is the same failure pattern as the earlier `TestLocalNI` failure in this run — container image unpack during `CreateVolume`/`UnpackClientImage` takes far longer than the 5-minute RUNNING timeout, not a true deadlock. Device logs show `CreateVolume(0c8f3913...)` / `UnpackClientImage` fire for ping1's volume at 17:13:23.042, with the app stuck reporting `CREATING_VOLUME` the whole time (confirmed by the paused device still showing that state at 17:21). Waiting past the test's own timeout (which the earlier investigation didn't do), the volume actually *did* complete — ping1, ping2, and pong all transitioned `CREATING_VOLUME → INSTALLED → RUNNING` around 17:20:11, i.e. ~6m48s after entering `CREATING_VOLUME`, well past the 5-minute limit. All three apps' `CreateVolume` calls started within the same second (17:13:23), so the unpacks serialized/competed for CPU. Live `uptime` shows the EVE device VM (configured with 4 vCPUs) reporting load average 3-4 while the physical host underneath only has 2 cores — i.e. the VM is CPU-oversubscribed by 2x, which plausibly explains why three concurrent image-layer extractions took ~7 minutes instead of the usual ~1 minute. This looks like host resource contention/oversubscription rather than a code-level hang, and it directly explains the earlier `TestLocalNI` failure's "stuck" `extract-...` snapshot too — that investigation simply stopped observing at the timeout rather than confirming it was permanently wedged.
#### TestLimitedIPSpace

##### Failure

```
timed out after 5m0.000771976s (excluding download) waiting for app "26e477ac-023f-49a4-adbd-d75277b3a6f5" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** Same pattern as both earlier failures in this run. Device logs show app1's volume (`c952acf9-71ac...`) entered `CREATING_VOLUME` at 17:30:21, with `containerhandler.CreateVolume` starting at 17:30:22.66 and only completing (`createContainerVolume ... DONE`) at 17:34:53.8 — a ~4m31s unpack that pushed the app past the 5-minute RUNNING deadline by mere seconds (app reached `INSTALLED` right at 17:34:53-54, i.e. it almost certainly went RUNNING shortly after the test gave up). This directly matches the `TestLocalNI` and `TestMoveAppBetweenNIs` failures already recorded in `live-investigation.md` for this run: an image-layer unpack during `CreateVolume` taking several minutes instead of the usual ~1 minute, not a real hang. Live checks confirm the same oversubscription condition previously identified — the EVE device is configured with 4 vCPUs (`grep -c ^processor /proc/cpuinfo` = 4) but the underlying physical host has only 2 cores, and the device's own load average (1.9–2.8) reflects real contention on that 2-core host. This is now a third occurrence of the identical signature within this single suite run, strongly confirming it's a recurring host-resource-oversubscription issue rather than an independent bug, and it shares the root cause with the earlier failures in this run.
#### TestFlowLog

##### Failure

```
timed out after 5m0.000792784s (excluding download) waiting for app "03e1a899-9b58-4cf3-8da2-b63c9a0477af" (flowlog-test-app) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Root cause:** This failure shares the exact same root cause as all three earlier failures in this run (`TestLocalNI`, `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`). The app `flowlog-test-app` entered `CREATING_VOLUME` at 17:41:55, and live inspection of the device's user-containerd shows a snapshot `extract-89294162-g0za` still stuck in `Active` state with a matching GC lease created at the identical timestamp (17:41:56) — the image-layer unpack simply hadn't finished by the 5-minute deadline (17:46:15), same pattern as before, not a true hang. The device is configured with 4 vCPUs but load average (2.46–2.84) on an oversubscribed 2-core host continues to slow down container-image extraction well past the normal ~1 minute. This is now the fourth occurrence of the identical signature within this single suite run, strongly reconfirming the host-resource-oversubscription issue already identified as recurring in this run's investigation ledger — not a new or independent bug.
#### TestPortForwarding

##### Failure

```
timed out after 5m0.000195226s (excluding download) waiting for app "59f87355-b730-4bf6-99f6-df6012b4aeb3" (app1) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

**Likely root cause:** Live inspection of app1's volume shows the exact same recurring pattern already logged four times in this run's ledger. Device logs show app1 (`59f87355...`) entered `CREATING_VOLUME` at 18:10:04, and three `UnpackClientImage` calls fired concurrently within the same ~1.4s window (18:10:06–18:10:08) for three different app images — confirming parallel image-layer unpacks competing for CPU, exactly as seen in `TestMoveAppBetweenNIs`, `TestLimitedIPSpace`, and `TestFlowLog`. App1 didn't reach `RUNNING` until 18:14:47, i.e. the unpack/boot sequence took ~4m43s, landing right at/past the 5-minute deadline — not a hang, just a slow-but-completing unpack. Live `uptime` on the device shows load average 5.29/4.09/2.06 on a device configured for 4 vCPUs, matching the previously-identified CPU-oversubscription condition on the underlying 2-core host. This is the fifth occurrence of the identical signature in this suite run and shares the same root cause already recorded in the ledger (host resource oversubscription slowing concurrent container-image unpacks past the test's fixed timeout) — not an independent bug.
