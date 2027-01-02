# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2027-01-02 -- 0.0.0-14.5-stable-08dcec0a (run #237)](https://github.com/lf-edge/eve/actions/runs/53245300614)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/237/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

Based on live and artifact evidence, here's the root cause.

**Root cause:** This is a recurrence of the long-documented "check-then-watch gap" in `TestDNSFunctionality`'s Phase 1 wait, not a new networking defect. Live `evetest eve info -t` shows the device state is already correct right now: eth0/eth1/eth2 have empty `networkErr` descriptions (no error) and eth3 carries exactly the expected `"interface eth3: no DNS server available"` error — precisely satisfying the test's predicate. However, `adam-stdout` shows the device's last `/info` POST to the controller landed at 04:19:26, while the Phase 1 `Eventually`/watch wait ran from 04:15:54 to the 04:22:54 timeout (420s) — no fresh `ZInfoDevice` push arrived in the final ~3m28s, so gomega's `Receive` matcher never fired even though the underlying DNS/DPC state had already converged correctly before the deadline. `evetest broker status` shows the host only lightly-to-moderately loaded (15% CPU, no swap), ruling out resource contention as a contributing factor.

This is a known, heavily recurring issue per `live-ledger.md` — the identical failure (same error text, same mechanism) occurred just last night (2027-01-01, run #232) with root cause attributed to zedagent's info-republish throttling, and that entry traces the pattern back to its first documented occurrence on 2026-12-06 (run #110), recurring repeatedly since (2026-12-13, 2026-12-19, 2026-12-25, etc.). Tonight is simply another instance of that same recurring gap, not a new regression.

No PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestIntermittentConnectivity

##### Failure

```

Unexpected error:
    <*fmt.wrapError | 0x25a7828bedc0>: 
    failed to execute script over SSH for app 6b70bf80-5d84-48a5-b1ff-de49914cf078: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution
    )
    {
        msg: "failed to execute script over SSH for app 6b70bf80-5d84-48a5-b1ff-de49914cf078: Process exited with status 2 (stderr: ping: http-server.test: Temporary failure in name resolution\n)",
        err: <*ssh.ExitError | 0x25a781c65a80>{
            Waitmsg: {status: 2, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

The background `evetest sdn logs` grep was just stopped after hitting its time limit (it was streaming live logs indefinitely, so it never would have finished on its own). This doesn't change the analysis — I already had sufficient evidence from `evetest eve logs` and the network model to support the conclusion above.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app a252c217-0216-44a1-93da-ac9fef15cc46 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

I have the full evidence now. Host is moderately loaded (18% CPU, no swap, 71% memory assigned to VMs), ruling out resource contention.

**Root cause:** This is the identical, known recurring `TestAppVTPM` regression documented in the ledger continuously since 2026-12-19 — tonight (2027-01-02) is at least its **15th consecutive** nightly occurrence. Live device logs for app `a252c217-0216-44a1-93da-ac9fef15cc46` reproduce the exact mechanism seen every prior night: at 04:10:19.948 `vtpm` logs `SHA-256 PCR bank supported: false (TPM enabled: false)` (interestingly contradicting `vaultmgr`'s earlier boot-time probe at 04:09:31.205 which reported `SHA-256 PCR bank supported: true (TPM enabled: true)` — the two probes of TPM state disagree within the same boot), and 93ms later `domainmgr` logs `Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` — the intentional fail-closed path from `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). As a result, no SWTPM process was ever launched for the app, exactly matching the test's assertion. HEAD (`08dcec0a6`) carries no vtpm/vaultmgr logic changes since the regression first appeared; the only recent vtpm-adjacent commit (`34c345c7b`, dom0-ztools pin refresh) is unrelated. `evetest broker status` shows the host moderately loaded (18% CPU, no swap, 71% memory assigned to VMs), ruling out resource contention as a contributing factor.

No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2027-01-01 -- 0.0.0-14.5-stable-08dcec0a (run #232)](https://github.com/lf-edge/eve/actions/runs/53085535958)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/232/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

Host is lightly loaded (9% CPU, no swap), ruling out resource contention. I have sufficient evidence now.

**Root cause:** This is the well-documented "check-then-watch gap" failure mode of `TestDNSFunctionality`'s Phase 1 wait — not a genuine networking defect. Live evidence (`evetest eve info -t`) confirms the device state is actually correct right now: eth0/eth1/eth2 have empty `networkErr` descriptions (no error) and eth3 has the expected "no DNS server available" error — exactly satisfying the test's predicate. However, `adam-stdout` shows the device's last `/info` POST to the controller landed at 04:33:17, while the Phase 1 `Eventually`/`WatchDeviceInfo` wait ran from 04:29:44 to the 04:36:44 timeout — no fresh `ZInfoDevice` push arrived in the final ~3m27s, so gomega's `Receive` matcher never fired even though the underlying state had already converged correctly. `evetest broker status` shows the host lightly loaded (9% CPU, no swap), ruling out environmental contention. This is a long-known, heavily recurring issue per `live-ledger.md`: this exact "check-then-watch gap" variant was first documented on 2026-12-06 (run #110) and has recurred repeatedly since (including 2026-12-13, 2026-12-19, 2026-12-25, and others) — tonight is simply another occurrence of that same zedagent-info-republish-throttling mechanism, not a new regression. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.195s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 3f16770b-e830-4be9-87ed-2663e7cd810d found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

**Root cause:** This is the same known, persistent `TestAppVTPM` regression documented in the ledger since 2026-12-19 — tonight (2027-01-01) is at least its **14th consecutive** nightly occurrence. Live device logs for app `3f16770b-e830-4be9-87ed-2663e7cd810d` reproduce the exact mechanism seen every prior night: at 04:11:26.178 `vtpm` logs `SHA-256 PCR bank supported: false (TPM enabled: false)`, and 78ms later `domainmgr` logs `Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` — the intentional fail-closed path from `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). As a result, no SWTPM process was ever launched for the app, exactly matching the test's assertion. HEAD (`08dcec0a6`, 2026-12-22) is unchanged from prior nights, with the only more-recent vtpm-adjacent commit (`34c345c7b`) being a dom0-ztools pin refresh, not a logic change. `evetest broker status` shows the host only moderately loaded (19% CPU, 70% memory assigned to VMs, no swap), ruling out resource contention as a contributing factor. No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2026-12-31 -- 0.0.0-14.5-stable-08dcec0a (run #227)](https://github.com/lf-edge/eve/actions/runs/52897895202)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/227/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3210daab2310
to receive something.
```

##### Claude's conclusion

I have sufficient evidence. The host/broker is lightly loaded (16% CPU, no swap), ruling out resource contention. This is the same root cause each time, so no PR diff context is needed here.

**Root cause:** This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since 2026-11-20 (run #29) and recurring in essentially every nightly run since — tonight (run #222... actually this is a subsequent run) is yet another consecutive occurrence with the identical "mgmt path migrated to the gateway app" signature. Live evidence confirms the exact same mechanism: `DevicePortConfigList/global.json` on the device shows the new static DPC (index 0, eth1 → `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`) failing with `"interface eth1: no DNS server available"`, while the fallback DPC (index 1) fails simultaneously because `eth0` reports `"link not up for interface eth0"` — both management paths down at once, exactly the documented pattern where nim's DPC reconciler hasn't promoted/converged the new static config within the test's 180s budget. The live `evetest eve status` snapshot confirms eth1 is still bound to its old DHCP lease (`10.60.20.127`), not the target static `10.60.20.5`, consistent with ongoing reconciliation. `evetest broker status` shows the host lightly loaded (16% CPU, no swap used), ruling out environmental/broker contention. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.111s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 64f3e3be-2d62-4152-9a45-00318e644daf found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is lightly loaded (16% CPU, no swap), ruling out resource contention as a cause.

###### Root cause

This is the identical, known recurring `TestAppVTPM` regression first documented in the ledger starting 2026-12-19 and reported every single night since through 2026-12-30 — tonight (2026-12-31) is at least its **13th consecutive** nightly occurrence. Live device logs for app `64f3e3be-2d62-4152-9a45-00318e644daf` reproduce the exact same mechanism each prior night hit: `vtpm` logs `SHA-256 PCR bank supported: false (TPM enabled: false)` at 04:18:57.578, immediately followed by `domainmgr` logging `Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key` at 04:18:57.643 — the intentional fail-closed path introduced by `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). As a result no SWTPM process was ever launched for the app, exactly matching the test's assertion. HEAD (`08dcec0a6`) is unchanged from the last several nights' occurrences, with no vtpm/vaultmgr commits since. `evetest broker status` shows the host lightly loaded (16% CPU, no swap), ruling out host contention. This does not share a root cause with the other failure in this run's ledger entry (the separate `TestMgmtTrafficRoutedViaApp` DPC-reconciler-timeout race). No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2026-12-30 -- 0.0.0-14.5-stable-08dcec0a (run #222)](https://github.com/lf-edge/eve/actions/runs/52675369873)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/222/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x193ca7990ee0
to receive something.
```

##### Claude's conclusion

**Root cause:** This is a recurrence of the long-standing `TestMgmtTrafficRoutedViaApp` DPC-reconciler-vs-180s-timeout race documented in the ledger continuously since 2026-11-20 (run #29) and present in essentially every nightly run since, including every day from 2026-12-25 through 2026-12-29 — tonight is at least its 8th+ consecutive occurrence. Live evidence shows this run hit an even more stubborn case than usual: the "Phase 4" config migrating mgmt traffic to eth1 (static `10.60.20.5/24`, gateway `10.60.20.150` via the gateway app, DNS `10.16.16.25`) was applied at 05:16:10, and the test's 180s wait (05:16:14→05:19:14) timed out with no metrics received. A live `DeviceNetworkStatus`/nim pull taken ~1 minute after the pause (05:20:18) shows the device is *still* not converged: eth1 shows `DNSServers: null` (never applying the configured `10.16.16.25`) with `LastError: "interface eth1: no DNS server available"` and `LastSucceeded` still at the zero time, while eth0 — the original mgmt port — has since gone `Up: false` with `LastError: "link not up for interface eth0"`, consistent with it being handed off to the gateway app's bridged WAN network and no longer usable as a direct nim L3 port. `evetest broker status` shows the host lightly loaded (12% CPU, no swap), ruling out resource contention. This does not share a root cause with any other failure collected in this run so far (only this test's artifacts exist in this run's directory). No PR diff was supplied, so no relatedness verdict applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.112s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 4dcd71ef-b6fb-4ab8-afa6-e0deabeb4563 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is lightly loaded (11% CPU, no swap), ruling out resource contention.

**Root cause:** This is a recurrence of the same known, persistent `TestAppVTPM` regression first documented in the ledger starting 2026-12-19 (run #167), recurring every single night since through 2026-12-29 — today, 2026-12-30, is at least its **twelfth** consecutive nightly occurrence. Live device logs for app `4dcd71ef-b6fb-4ab8-afa6-e0deabeb4563` show the identical mechanism: at 05:30:31.153 `domainmgr` logged `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"`, the intentional fail-closed path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). No SWTPM process was ever launched for the app, matching the test's assertion exactly. HEAD (`08dcec0a6`) is unchanged from the prior night's occurrence, and `evetest broker status` shows the host lightly loaded (11% CPU, no swap), ruling out resource contention. This is the same persistent TPM-probe-reliability issue documented repeatedly in the ledger, not a new regression, and does not appear to share a root cause with any other failure collected in this run. No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2026-12-29 -- 0.0.0-14.5-stable-08dcec0a (run #217)](https://github.com/lf-edge/eve/actions/runs/52445270830)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/217/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3f2901771180
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same long‑standing, recurring `TestMgmtTrafficRoutedViaApp` DPC‑reconciler‑vs‑180s‑timeout race that has appeared in the ledger continuously since 2026‑11‑20 (run #29) and on nearly every subsequent night, including 2026‑12‑25 through 2026‑12‑28 — tonight is at least its 7th+ consecutive occurrence with the identical "mgmt path migrated to the gateway app" signature.

Live evidence reproduces the exact mechanism: `evetest eve config` shows the migrated config (eth1 → static `10.60.20.5/24`, gateway `10.60.20.150` via the gateway app, DNS `10.16.16.25`) was applied with `configTimestamp: 2026-12-29T06:02:03Z`, and the test's 180s wait timed out at `06:05:03` per `gotest.json`. A live `DeviceNetworkStatus` pull taken right after the pause shows eth1's DPC only converged at `LastSucceeded: 06:05:38` (with a `LastFailed: 06:05:28` just before it) — i.e. nim's reconciler finished promoting the new static config roughly 35 seconds *after* the test's deadline had already expired, exactly the long‑documented pattern. `evetest broker status` shows the host lightly loaded (11% CPU, no swap, 67% memory assigned to VMs), ruling out resource contention as a contributing factor.

This does not appear to share a root cause with any other failure collected so far in this run (only this test's artifacts are present). No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.028s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 53becf00-5a5f-4960-bec6-1324afed3b90 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is lightly loaded (11% CPU, no swap), ruling out resource contention. HEAD is unchanged from yesterday's run (`08dcec0a6`), with no vtpm/vaultmgr-related commits since.

**Root cause:** This is the same known, recurring `TestAppVTPM` regression, first documented in the ledger on 2026-12-19 (run #167) and present every single night since through 2026-12-28 — today, 2026-12-29, is at least its **eleventh** consecutive nightly occurrence. Live device logs reproduce the identical mechanism exactly: `vtpm` logged `"SHA-256 PCR bank supported: false (TPM enabled: false)"` at 05:04:44.944 for app `53becf00-5a5f-4960-bec6-1324afed3b90`, immediately causing `domainmgr` to log `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` at 05:04:45.032 — the intentional fail-closed path (`3f1d28aad`, "vtpm: fail a launch when the PCR bank probe fails"). No SWTPM process was ever launched, matching the test's assertion precisely. `evetest broker status` shows the host lightly loaded (11% CPU, no swap), ruling out resource contention. HEAD (`08dcec0a6`) is unchanged since yesterday's occurrence with no vtpm/vaultmgr-related commits in between (the `47164c8a7`/`c74b66cad`/`8a69b242c` retry/fail-closed work predates the 2026-12-19 regression start and has not resolved it), so this remains the persistent TPM-probe-reliability/transient-read issue rather than a new regression. It does not share a root cause with any other failure in this run's artifacts.

No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2026-12-28 -- 0.0.0-14.5-stable-08dcec0a (run #212)](https://github.com/lf-edge/eve/actions/runs/52220864311)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/212/)

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Told to stop trying after 1.012s.
Stop waiting for: volume is delivered from the container registry
Volume reports an error: Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(d067a59b-3191-4242-8c3d-460630ede0c8) error: Get(zedagent/DatastoreConfig) unknown key d067a59b-3191-4242-8c3d-460630ede0c8
uuid:"2f2456d8-47c3-4a43-a844-905771c7e7f7" displayName:"container-registry-test" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1798431218 nanos:191075261}} state:RESOLVING_TAG volumeErr:{description:"Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(d067a59b-3191-4242-8c3d-460630ede0c8) error: Get(zedagent/DatastoreConfig) unknown key d067a59b-3191-4242-8c3d-460630ede0c8" timestamp:{seconds:1798431218 nanos:220349346} severity:SEVERITY_NOTICE entities:{entity:ENTITY_CONTENT_TREE entity_id:"7b267f60-437e-40d1-b1cd-54ccfb70b1b5"} retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

Host is lightly loaded (16% CPU, no swap, 72% memory assigned), ruling out host contention as a contributing factor.

###### Root cause

This is the known, recurring `DatastoreConfig` pubsub-propagation race: volumemgr's `lookupDatastoreConfig()` subscription to `zedagent/DatastoreConfig` momentarily lagged behind zedagent creating the datastore object in the same initial config-apply batch, producing the one-time "unknown key" error. Live SSH confirms the self-heal: `/run/zedagent/DatastoreConfig/d067a59b-....json` is now fully populated, and `VolumeStatus` for `container-registry-test` shows `State:109` (CREATED_VOLUME), `Progress:100`, `Error:""`. This exact signature (`TestDatastoreSuite/TestContainerRegistry` hitting this race) has recurred repeatedly in the ledger — first documented 2026-11-21 (as `TestVolumes`/`v-docker`), and specifically as `TestContainerRegistry` on 2026-12-19, 2026-12-20, and 2026-12-23 — making this at least its fifth-plus occurrence. `evetest broker status` shows the host lightly loaded (16% CPU, no swap), ruling out host contention. The test's short `StopIf`-style wait (~1s here) is too brief to tolerate this harmless, self-healing race, turning a transient non-issue into a hard failure. No PR diff was provided, so no relatedness verdict applies.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.002s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7814 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.1" serialNumber:"KF5ETSKA" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798431731 nanos:169877910}} localName:"eth0" proxy:{}} network:{macAddr:"1e:68:56:62:e1:30" devName:"ethernet1" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798431791 nanos:292490188}} localName:"eth1" proxy:{}} network:{macAddr:"ce:30:0f:9c:43:d9" devName:"ethernet2" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1798431791 nanos:276557021} severity:SEVERITY_ERROR} localName:"eth2" proxy:{}} network:{macAddr:"d6:42:ef:26:d8:c8" devName:"ethernet3" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network" timestamp:{seconds:1798431791 nanos:275264428} severity:SEVERITY_ERROR} localName:"eth3" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtOnly} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByBaseOS:true ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"} usage:PhyIoUsageMgmtOnly} dns:{DNSservers:"10.35.4.25:53" DNSservers:"10.35.0.25:53" DNSservers:"10.35.1.25:53"} storageList:{device:"nbd5"} storageList:{device:"nbd14"} storageList:{mountPath:"/" total:3907} storageList:{device:"nbd13"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd3"} storageList:{device:"nbd1"} storageList:{device:"nbd0"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd15"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/hostfs" total:265} storageList:{mountPath:"/persist/vault/verifier"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd9"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/persist/status"} storageList:{device:"nbd2"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/clear"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd6"} storageList:{device:"nbd4"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd12"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/vault"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd10"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} bootTime:{seconds:1798431248} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-14.5-stable-08dcec0a-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"0afab846-6696-4135-b6c0-7084372ce690" lastRebootReason:"NORMAL: First boot of device - at 2026-12-28T04:14:42.775935798Z" lastRebootTime:{seconds:1798431282 nanos:775935798} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1798431359 nanos:503780543} lastSucceeded:{seconds:1798431791 nanos:292842015} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true dhcpType:4 subnet:"172.30.0.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798431731 nanos:169877910}} usage:PhyIoUsageMgmtOnly networkUUID:"43cf0537-9e52-4e97-b640-5fbf3e7a22fc" cost:2 mtu:1500} ports:{ifname:"eth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"172.30.1.0/24" domainname:"test." proxy:{} macAddr:"1e:68:56:62:e1:30" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798431791 nanos:292490188}} usage:PhyIoUsageMgmtAndApps networkUUID:"9463fb65-cd8e-41ac-90e1-84f06c2635cd" cost:2 mtu:1500} ports:{ifname:"eth2" name:"ethernet2" isMgmt:true dhcpType:4 subnet:"172.30.2.0/24" domainname:"test." proxy:{} macAddr:"ce:30:0f:9c:43:d9" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1798431791 nanos:276557021} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"64a583c9-d204-43dc-b256-3f4d9697e8e2" cost:1 mtu:1500} ports:{ifname:"eth3" name:"ethernet3" isMgmt:true free:true dhcpType:4 subnet:"172.30.3.0/24" domainname:"test." proxy:{} macAddr:"d6:42:ef:26:d8:c8" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network" timestamp:{seconds:1798431791 nanos:275264428} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtOnly networkUUID:"b9bc89cd-8091-4011-8d82-5997bfb3d97d" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1798431351 nanos:325244343} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\xcc\x01\"\xc9\xe5\xfd\x84AV\xcdr?\xb5\xee\xc48\xc1\xd2(\x99\x8c\xe2l97\x95\xc9\xe3\t\x16\xee;"} configItemStatus:{configItems:{key:"agent.nim.debug.loglevel" value:{value:"debug"}} configItems:{key:"agent.nim.debug.remote.loglevel" value:{value:"debug"}} configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testduration" value:{value:"10"}} configItems:{key:"timer.port.testinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1798431361 nanos:199546897} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

This is the same known, recurring **eth2 "no DNS server available despite valid configured DNS servers"** bug, first documented in the ledger on 2026-11-22 (run #39) and recurring on 2026-11-25, 2026-11-26, 2026-11-30, and most recently just two nights ago on 2026-12-26 (run #202) — this is at least its 6th occurrence, with the identical failure predicate string (`All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy`).

Live evidence reproduces the exact mechanism: `/run/nim/DeviceNetworkStatus/global.json` shows eth2 has `DNSServers:["10.35.7.25","10.35.3.25"]` correctly configured but `LastSucceeded:"0001-01-01T00:00:00Z"` (never succeeded) with `LastError:"...interface eth2: no DNS server available"`. `/etc/resolv.conf` shows why: nim writes nameservers per-interface-discovery order (`eth3, eth0, eth1, eth2, eth1`), so eth2's only nameserver line (`10.35.3.25`) lands 4th — beyond the Go stdlib resolver's legacy 3-line read limit — so every nameserver gets skipped as "from a different network," matching eth3's analogous documented failure for the same reason. `evetest broker status` shows the host moderately loaded (23% CPU, load 20/96 cores, no swap) — not a contributing factor.

This failure is independent from the other config-in-this-session information (no PR diff was supplied for this investigation, so no relatedness verdict applies).
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3018693acf50
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-vs-180s-timeout race documented in the ledger continuously since 2026-11-20 (run #29), and it occurred again just yesterday, 2026-12-27 (run #207), with the identical "mgmt path migrated to the gateway app" signature — this is at least its 6th+ consecutive/near-consecutive nightly occurrence.

Live evidence reproduces the exact mechanism: config v3 (migrating eth1 to static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` via the gateway app) was fetched at 04:50:07, and the test's 180s wait ran from 04:50:09 to the 04:53:09 timeout. A live check taken moments after the pause shows `DevicePortConfigList` for the new static DPC recording `LastFailed: 04:53:32` (`"no DNS server available"` / `context deadline exceeded`) immediately followed by `LastSucceeded: 04:53:42` — i.e. the DPC reconciler only converged roughly 33 seconds *after* the test's deadline had already expired, exactly the long-documented pattern where nim's reconciler doesn't finish promoting the new static config within the 180s budget. `evetest broker status` shows the host lightly loaded (6% CPU, no swap), ruling out resource contention.

This does not share a root cause with this run's other already-investigated failure (`TestDNSFunctionality`, an eth2 DNS-ordering/resolv.conf-line-limit bug per `live-investigation.md`) — it's the separate, independently well-known DPC-reconciler-timing race specific to this test. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.210s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app afb92106-416b-4c44-a69a-b137c54ab17d found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

HEAD at `08dcec0a6` matches yesterday's run, with nothing vtpm/vaultmgr-related in between. I have enough evidence now.

###### Root cause

This is the same recurring `TestAppVTPM` regression first documented in the ledger starting 2026-12-19 (run #167), and it has recurred every single night since (confirmed through 2026-12-27, its ninth consecutive occurrence) — today, 2026-12-28, is at least its **tenth** consecutive nightly occurrence. Live device logs for app `afb92106-416b-4c44-a69a-b137c54ab17d` reproduce the identical mechanism exactly: `vtpm` logged `"SHA-256 PCR bank supported: false (TPM enabled: false)"` at 04:27:31.161, immediately causing `domainmgr` to fatally log `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` at 04:27:31.232 — the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). No SWTPM process was ever launched for the app, matching the test's assertion precisely. `evetest broker status` shows the host lightly loaded (13% CPU, no swap used), ruling out resource contention as the cause. HEAD (`08dcec0a6`) is unchanged since yesterday's occurrence with no vtpm/vaultmgr-related commits in between, so this remains the persistent TPM-probe-reliability/transient-read issue in the environment rather than a new regression, and it does not appear to share a root cause with any other failure in this run (only `TestAppVTPM` and `TestAppArmorEnabled` have artifacts in this suite's directory).

## [2026-12-27 -- 0.0.0-14.5-stable-08dcec0a (run #207)](https://github.com/lf-edge/eve/actions/runs/52053882449)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/207/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

The "check-then-watch gap" variant of TestDNSFunctionality was first identified on 2026-12-06 (run #110), and recurs frequently since then (e.g. 2026-12-19/25 entries at lines 123, 218 are this same run's earlier entries — confirmed recurring on 2026-12-19 and 2026-12-25 too, per the grep above).

###### Root cause

This is a recurrence of the known **"check-then-watch gap"** failure mode of `TestDNSFunctionality`'s Phase 1 wait, first documented in the ledger on **2026-12-06 (run #110)** and seen repeatedly since (including just yesterday's run, 2026-12-25). Live evidence confirms the device state is actually healthy: `evetest eve info -t` right now shows eth0/eth1/eth2 with empty errors and the exact expected DNS sets, eth3 with its expected DNS-resolution error, and no DPC `lastError` — i.e. Phase 1's predicate is already satisfied. But Adam's `info/` pubsub store shows the last **full** `ZiDevice` (`ZInfoDevice`) push landed at 04:17:14, just before the Phase-1 `Eventually` wait began at 04:17:31; every message after that for the full 420s window (04:18:38, 04:19:48, 04:20:48) was a `ZiNTPSources` report, not `ZInfoDevice`, and nothing at all arrived in the final ~3m43s before the 04:24:31 timeout. EVE's own `nim` logs show the DPC actually converged to success by 04:18:13 (`DPC_SUCCESS`, `LastSucceeded`), well inside the budget — so the state became correct quickly, but zedagent never re-published a fresh full `ZInfoDevice` to notify the test's `WatchDeviceInfo` channel, causing gomega's `Eventually(...).Should(Receive(...))` to time out with "channel must receive something" even though the thing it was waiting for was already true. This is not a genuine networking defect and no PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x113b7ed26150
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (11% CPU, no swap), ruling out broker contention as the cause.

###### Root cause

This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, recurring in nearly every subsequent run including the two most recent nights (2026-12-26 run #202, 2026-12-25 run #197), all with the identical "mgmt path migrated to the gateway app" signature. Live evidence confirms the same mechanism exactly: config v3 (migrating eth1 to static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` via the gateway app) was fetched at 04:54:29, and `adam-stdout` shows that was the device's *last* contact with the controller at all — no subsequent metrics/info/config POST ever arrived, through the 180s timeout (04:57:29) and still none as of the live check several minutes later. A live `evetest eve info` snapshot confirms eth1 is still stuck on its old DHCP-leased `10.60.20.127/24`, not the target static `10.60.20.5`, with `"interface eth1: no DNS server available"`, and `evetest eve ssh` itself fails with "no reachable endpoint among [10.60.20.5:22]" — nim's DPC reconciler simply hasn't promoted/converged the new static config within the 180s budget, exactly the long-documented pattern. This does not share a root cause with the earlier `TestDNSFunctionality` failure in this same run (a distinct zedagent info-republish/watch-gap issue per `live-investigation.md`) — it's the separate, independently well-known nim DPC-reconciler-vs-180s-timeout race specific to this test.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 85fc0108-1fad-4d1e-a123-3e022e50d786 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is at 20% CPU, no swap used — not overcommitted, consistent with past entries ruling out resource contention.

###### Root cause

This is the same known, recurring `TestAppVTPM` regression documented in the ledger continuously since 2026-12-19 (run #167) and present every single night through 2026-12-26 — today, 2026-12-27, is at least its **ninth** consecutive nightly occurrence. Live device logs reproduce the identical mechanism exactly: `vaultmgr` probed the TPM and reported `SHA-256 PCR bank supported: true (TPM enabled: true)` at 04:33:52.211, but roughly 51 seconds later at 04:34:43.121, `vtpm` probed the *same* TPM for app `85fc0108-1fad-4d1e-a123-3e022e50d786` and got `SHA-256 PCR bank supported: false (TPM enabled: false)` — an inconsistent read from the same device within under a minute — immediately causing `domainmgr` to log `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` at 04:34:43.171. No SWTPM process was ever launched for the app, exactly matching the test's assertion. `evetest broker status` shows the host at only 20% CPU with no swap used, ruling out resource starvation. HEAD (`08dcec0a6`) postdates all prior occurrences with no vtpm/vaultmgr-related changes in between, so this is the persistent TPM-probe-reliability/transient-read issue, not a new regression, and it does not share a root cause with any other suite in this run.

### TestStorageSuite: failure analysis

#### TestVolumesOnZFS

##### Failure

```

Told to stop trying after 0.032s.
Stop waiting for: volume v-vhdx is created
Volume reports an error: createTargetVhost for volume v-vhdx: TargetCreateFileIODev(/dev/zvol/persist/vault/volumes/598f79cc-0316-4d80-8dd4-3220db466690.0, 598f79cc-0316-4d80-8dd4-3220db466690#0, 500140509e815159): error set enable: write /hostfs/sys/kernel/config/target/core/iblock_0/598f79cc-0316-4d80-8dd4-3220db466690#0/enable: no such file or directory
uuid:"598f79cc-0316-4d80-8dd4-3220db466690"  displayName:"v-vhdx"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1798345867  nanos:839875032}}  state:CREATING_VOLUME  progressPercentage:100  volumeErr:{description:"createTargetVhost for volume v-vhdx: TargetCreateFileIODev(/dev/zvol/persist/vault/volumes/598f79cc-0316-4d80-8dd4-3220db466690.0, 598f79cc-0316-4d80-8dd4-3220db466690#0, 500140509e815159): error set enable: write /hostfs/sys/kernel/config/target/core/iblock_0/598f79cc-0316-4d80-8dd4-3220db466690#0/enable: no such file or directory"  timestamp:{seconds:1798345877  nanos:517124497}  severity:SEVERITY_ERROR}
```

##### Claude's conclusion

###### Root cause

The test `TestVolumesOnZFS`/`v-vhdx` failed immediately because `t.Eventually(...).StopIf(volumeHasError)` treats the volume's first reported error as a hard stop — but the error here was transient. Device logs confirm: at 04:31:17.517 `volumemgr` reported `TargetCreateFileIODev(...): error set enable: ... no such file or directory` for `598f79cc-...`, but the `/dev/zvol/.../598f79cc-...0` device symlink wasn't created by `zfsmanager`'s `deviceWatcher` until 04:31:18.466 — **after** pillar's `tgt.TargetCreateIBlock` tried to enable the LIO IBLOCK backstore pointing at that `udev_path`. Writing `"1"` to the backstore's `enable` configfs attribute is what makes the kernel open the underlying `udev_path` device, and it failed with ENOENT because the zvol device node hadn't appeared on disk yet — a race between the zvol-ready notification and the actual udev-created symlink. The error self-healed within ~6 seconds: `volumemgr` retried, succeeded, and logged "Clearing volume error ..." at 04:31:23.876, with the volume reaching `CREATED_VOLUME` shortly after. Live inspection of `/sys/kernel/config/target/core/iblock_0/598f79cc-.../enable` now shows the file present and populated, confirming full recovery.

This is a new/first-seen instance of this specific LIO/configfs-vs-zvol-symlink race (no `TargetCreateFileIODev`/`iblock_0` hits in the ledger) — it's not the same root cause as the ledger's recurring `TestStorageSuite/TestVolumes` `DatastoreConfig` pubsub race (that's a different subsystem), though it follows the same general pattern already noted there: a benign, self-healing transient error that the test's `StopIf`-on-first-error logic turns into a hard failure instead of tolerating. Broker status shows the host is healthy (15% CPU, abundant free memory), ruling out resource contention as a contributing factor.

## [2026-12-26 -- 0.0.0-14.5-stable-08dcec0a (run #202)](https://github.com/lf-edge/eve/actions/runs/51893747586)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/202/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7814 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.1" serialNumber:"HSVM69ZD" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798258969 nanos:560170605}} localName:"eth0" proxy:{}} network:{macAddr:"1e:68:56:62:e1:30" devName:"ethernet1" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798258909 nanos:442269197}} localName:"eth1" proxy:{}} network:{macAddr:"ce:30:0f:9c:43:d9" devName:"ethernet2" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1798258969 nanos:547093643} severity:SEVERITY_ERROR} localName:"eth2" proxy:{}} network:{macAddr:"d6:42:ef:26:d8:c8" devName:"ethernet3" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network" timestamp:{seconds:1798258969 nanos:546047647} severity:SEVERITY_ERROR} localName:"eth3" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtOnly} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByBaseOS:true ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"} usage:PhyIoUsageMgmtOnly} dns:{DNSservers:"10.35.4.25:53" DNSservers:"10.35.0.25:53" DNSservers:"10.35.1.25:53"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{device:"nbd5"} storageList:{mountPath:"/" total:3907} storageList:{device:"nbd15"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"nbd13"} storageList:{device:"nbd9"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/tmp"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd4"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd10"} storageList:{device:"nbd2"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd12"} storageList:{device:"nbd14"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/hostfs" total:265} storageList:{mountPath:"/persist/clear/volumes"} storageList:{device:"vda" total:65536} storageList:{device:"nbd0"} storageList:{device:"nbd11"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd3"} bootTime:{seconds:1798258473} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-14.5-stable-08dcec0a-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"5c4cb87f-a233-43c0-9900-36d11c0f3ef4" lastRebootReason:"NORMAL: First boot of device - at 2026-12-26T04:15:09.069980691Z" lastRebootTime:{seconds:1798258509 nanos:69980691} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1798258589 nanos:613406962} lastSucceeded:{seconds:1798258969 nanos:560373081} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true dhcpType:4 subnet:"172.30.0.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798258969 nanos:560170605}} usage:PhyIoUsageMgmtOnly networkUUID:"743e0af2-1d37-4092-b8f2-f7f02ba4ff7b" cost:2 mtu:1500} ports:{ifname:"eth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"172.30.1.0/24" domainname:"test." proxy:{} macAddr:"1e:68:56:62:e1:30" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798258909 nanos:442269197}} usage:PhyIoUsageMgmtAndApps networkUUID:"6d9606ac-b946-4cf8-962d-ff23711fbd02" cost:2 mtu:1500} ports:{ifname:"eth2" name:"ethernet2" isMgmt:true dhcpType:4 subnet:"172.30.2.0/24" domainname:"test." proxy:{} macAddr:"ce:30:0f:9c:43:d9" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1798258969 nanos:547093643} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"3e4e15be-9676-4c00-98b3-b7c063180449" cost:1 mtu:1500} ports:{ifname:"eth3" name:"ethernet3" isMgmt:true free:true dhcpType:4 subnet:"172.30.3.0/24" domainname:"test." proxy:{} macAddr:"d6:42:ef:26:d8:c8" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network" timestamp:{seconds:1798258969 nanos:546047647} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtOnly networkUUID:"7852e380-e4a0-4b95-96cf-51377873de96" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1798258577 nanos:605310375} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\x8b\x1a\xb6\x80\xb0?o\xcbt\\j\xac\xe2xS\x90\x18l\xdaɗ\x8e\xd7l\xd8x-\x1f\xe7\"\x9eM"} configItemStatus:{configItems:{key:"agent.nim.debug.loglevel" value:{value:"debug"}} configItems:{key:"agent.nim.debug.remote.loglevel" value:{value:"debug"}} configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testduration" value:{value:"10"}} configItems:{key:"timer.port.testinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE} api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG optional_capabilities:{}
```

##### Claude's conclusion

Host is lightly loaded (13% CPU, no swap), ruling out broker contention. I have enough evidence now.

###### Root cause

`TestDNSFunctionality`'s Phase 1 (`Eventually` poll started 04:16:42, timed out at 04:23:42) never saw eth2 reach a healthy state because eth2 persistently fails its connectivity probe with `interface eth2: no DNS server available`, even though its `DeviceNetworkStatus.DNSServers` correctly lists both configured servers (`10.35.7.25` static + `10.35.3.25` DHCP) — confirmed live via `/run/nim/DeviceNetworkStatus/global.json` (`LastSucceeded: 0001-01-01T00:00:00Z` for eth2, i.e. it has *never* succeeded). Live `/etc/resolv.conf` shows why: nim's `getIntendedGlobalCfg`/`ResolvConfConfigurator` (`pkg/pillar/dpcreconciler/linux.go:913-941`) builds resolv.conf purely from `NetworkMonitor.GetInterfaceDNSInfo()` (OS/DHCP-discovered servers only), silently dropping every statically-configured DNS server (10.35.5.25/10.35.6.25/10.35.7.25) that's only reflected in `DeviceNetworkStatus` for status-reporting purposes. Combined with the Go stdlib resolver's documented historical limit of reading only the first 3 nameserver lines from resolv.conf (called out explicitly in `pkg/pillar/controllerconn/resolver.go:4-27`), none of the lines that survive (`10.35.4.25`, `10.35.0.25`, `10.35.1.25`) belong to eth2, so every nameserver gets skipped as "from a different network" and the probe fails every cycle.

This is a **known, recurring issue**: the identical eth2-specific "no DNS server available despite valid DNS servers" mechanism was first documented in the ledger on **2026-11-22 (run #39)**, and recurred on 2026-11-25, 2026-11-26, and 2026-11-30 — this is at least its 5th occurrence, though the first since 2026-11-30 (intervening nights more often hit a different, unrelated watch-gap flake in this same test). No PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x22f008d324d0
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented repeatedly in the ledger since 2026-11-20 (run #29), most recently just two days ago (2026-12-24, run #192) with the identical "mgmt path migrated to the gateway app" signature. Live evidence confirms the mechanism exactly: config v3 (migrating mgmt to the gateway app, eth1 → static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`) was applied at 04:54:07, and the test began its 180s wait at 04:54:08, timing out at 04:57:08. A live check taken well after the pause (04:58:02, nearly 4 minutes after config apply) shows the device still hasn't converged: `ip addr show eth1` still reports the old DHCP-leased `10.60.20.127/24`, not the target static `10.60.20.5`, and `DevicePortConfigList` confirms the new DPC (`CurrentIndex: 0`) is still failing with `"interface eth1: no DNS server available"` / `context deadline exceeded`, while the old fallback DPC also fails (`eth0: link not up`, `eth1: no DNS server available`) — both management paths down simultaneously, exactly the long-documented pattern where nim's DPC reconciler simply hasn't finished promoting/applying the new static config within the 180s test budget. `evetest broker status` shows the host lightly loaded (5% CPU, no swap), ruling out environmental/broker contention.

This does **not** share a root cause with the other failures already investigated in this run (`TestDNSFunctionality`'s zedagent info-republish/watch-gap, and `TestPortFailover`'s DPC-compression-vs-controller-republish race) — it's the separate, independently well-known nim DPC-reconciler-vs-180s-timeout race specific to this test, a known/recurring issue since 2026-11-20 with at least 5 prior documented occurrences (most recently 2026-12-24, 2026-12-23, 2026-12-21).

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.185s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app e528f1c1-f9e8-428c-a284-cfe2a0916f72 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This confirms it precisely: `vaultmgr` reported `SHA-256 PCR bank supported: true` at 04:23:10, but `vtpm` then reported `SHA-256 PCR bank supported: false (TPM enabled: false)` at 04:25:15 for this app launch — the exact inconsistent-probe-read pattern. Host (12% CPU, no swap) rules out contention.

**Root cause:** This is the same known, recurring `TestAppVTPM` regression first documented in the ledger starting 2026-12-19 (run #167) and recurring every single night since (12-20 through 12-25) — today, 2026-12-26, is at least its **eighth** consecutive nightly occurrence. Live evidence reproduces the identical mechanism exactly: `vaultmgr` probed `SHA-256 PCR bank supported: true (TPM enabled: true)` at 04:23:10.149, but moments later at 04:25:15.297, `vtpm` probed the *same* TPM for app `e528f1c1-f9e8-428c-a284-cfe2a0916f72` and got `SHA-256 PCR bank supported: false (TPM enabled: false)` — an inconsistent read from the same device within ~2 minutes — which triggered `domainmgr`'s intentional refusal (`"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"`, added in `3f1d28aad`). No SWTPM process was ever launched for the app, exactly matching the test's assertion. `evetest broker status` shows the host lightly loaded (12% CPU, no swap, though load average ~13-16 reflects the 69 concurrently running VMs — not atypical for this broker), ruling out resource starvation as the cause. HEAD (`08dcec0a6`) postdates all prior occurrences by several days with no vtpm/vaultmgr-related changes in between, so this remains the persistent TPM-probe-reliability/transient-read issue rather than a new regression, and does not share a root cause with any other suite in this run (no other suite has failed yet).

## [2026-12-25 -- 0.0.0-14.5-stable-08dcec0a (run #197)](https://github.com/lf-edge/eve/actions/runs/51721008611)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/197/)

### TestDatastoreSuite: failure analysis

#### TestLocalDatastore

##### Failure

```

Told to stop trying after 0.621s.
Stop waiting for: volume is delivered from the local datastore and passes SHA256 verification
Volume reports an error: Found error in content tree local-datastore-test-image attached to volume local-datastore-test: Retry download in 1m0s: local-datastore-test.bin failed: lookupDatastoreConfig(772182ed-8989-4109-aed0-4b3d055def9d) error: Get(zedagent/DatastoreConfig) unknown key 772182ed-8989-4109-aed0-4b3d055def9d
uuid:"f06256bb-2e33-45b8-a9cb-79c213faa4e2" displayName:"local-datastore-test" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1798172110 nanos:731993003}} state:DOWNLOAD_STARTED volumeErr:{description:"Found error in content tree local-datastore-test-image attached to volume local-datastore-test: Retry download in 1m0s: local-datastore-test.bin failed: lookupDatastoreConfig(772182ed-8989-4109-aed0-4b3d055def9d) error: Get(zedagent/DatastoreConfig) unknown key 772182ed-8989-4109-aed0-4b3d055def9d" timestamp:{seconds:1798172110 nanos:774502416} severity:SEVERITY_NOTICE entities:{entity:ENTITY_CONTENT_TREE entity_id:"2d166f0c-835b-4ed5-9109-ba1608505c89"} retry_condition:"Will retry in 1m0s; have retried 0 times"}
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the same self-healing `DatastoreConfig` pubsub-propagation race seen repeatedly in prior ledger entries, just caught even earlier in its window this time. At config-apply (04:15:10), volumemgr's `lookupDatastoreConfig(772182ed-...)` hit "unknown key" because its subscription to `zedagent/DatastoreConfig` hadn't yet received the datastore object zedagent created in the same initial config batch — but live SSH now shows `/run/zedagent/DatastoreConfig/772182ed-....json` is fully populated (no error) and `VolumeStatus` for volume `f06256bb-...` (`local-datastore-test`) shows `State:110` (CREATED_VOLUME), `Error:""`, `Progress:100`, `CreateTime:04:15:11.39` — i.e. it resolved **within about 1 second** of the error. The test's `StopIf`-style wait here was only 0.621s, even shorter than the margins that have tripped this race before, so it caught the transient mid-propagation instead of tolerating it. `evetest broker status` shows the host lightly loaded (16% CPU, no swap), ruling out environmental contention.

This is the identical mechanism documented extensively in the ledger (first 2026-11-21, recurring as `v-docker`/`TestVolumes` and `TestContainerRegistry` through 2026-12-19, -20, -21, -23), though this is the first time it's specifically been observed hitting `TestLocalDatastore`/`local-datastore-test` by name — same root cause, new test instance. No other suite failed in this run to correlate with, and no PR diff was supplied, so no relatedness verdict applies.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

I have sufficient evidence to write the root-cause conclusion without further digging.

###### Root cause

This is the well-documented **"check-then-watch gap"** failure mode of `TestDNSFunctionality`, not a genuine networking defect. Live evidence:

- The test entered its 420s Phase‑1 wait at `04:30:32` (timeout `04:37:32`). nim's logs show the device's real `DeviceNetworkStatus` fully converged to the exact state the test wants (eth0/eth1/eth2 with correct multi-entry DNS server lists and no errors, eth3 with the intentionally-injected `"no DNS server available"` error) by `04:30:25.3`, i.e. essentially the moment the config was applied — the last "important change" nim/diag logged was at `04:30:25.368`, and no further port-state change occurred for the rest of the run. Live SSH now confirms this same correct, healthy state persists on the still-paused device.
- The controller's `ZInfoDevice` history (`adam-db/.../info/`) shows only one full report (94KB, carrying `DeviceNetworkStatus`) at `~04:30`, followed solely by small `ZiNTPSources`-only partial reports at `04:31`, `04:34`, and `04:40` — zedagent never re-published a full `ZInfoDevice` once it judged the port/DNS state unchanged from what it already reported, starving the test's `WatchDeviceInfo`/`Receive` channel for the entire 420s budget even though the live device state was correct essentially instantly.
- `evetest broker status` was not the bottleneck here (device converged in under a second; this isn't a slow-boot/host-contention case).

This is a **known, recurring issue**, the same mechanism first documented in the ledger on **2026-12-06 (run #110)**, and recurring on 2026-12-14, 2026-12-15, 2026-12-18, 2026-12-20, and most recently **yesterday, 2026-12-24 (run #192)** — this is at least its 7th occurrence. No PR diff was supplied for this investigation, so no relatedness verdict applies.
#### TestPortFailover

##### Failure

```

Timed out after 180.001s.
Expected to satisfy: DPC=zedagent healthy and both eth0 and eth1 have IPv4
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7815 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.1" serialNumber:"YD70QPOZ" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798173909 nanos:456961719}} localName:"eth0" proxy:{}} network:{macAddr:"1e:68:56:62:e1:30" devName:"ethernet1" IPAddrs:"172.20.21.42" defaultRouters:"172.20.21.1" dns:{DNSservers:"10.16.17.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1798173909 nanos:456987964}} localName:"eth1" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} dns:{DNSservers:"10.16.16.25:53" DNSservers:"10.16.17.25:53"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{mountPath:"/persist/netdump"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd15"} storageList:{mountPath:"/hostfs" total:265} storageList:{device:"nbd14"} storageList:{device:"nbd5"} storageList:{device:"nbd7"} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{mountPath:"/persist/status"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{device:"nbd4"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd11"} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd9"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd0"} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{device:"vda" total:65536} storageList:{mountPath:"/config" total:1} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{mountPath:"/persist/agentdebug"} storageList:{device:"nbd3"} storageList:{device:"nbd10"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist/log"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/ingested"} storageList:{device:"nbd13"} storageList:{mountPath:"/" total:3907} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/certs"} storageList:{device:"nbd8"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd1"} storageList:{mountPath:"/persist/checkpoint"} storageList:{mountPath:"/persist/vault/downloader"} bootTime:{seconds:1798173759} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-14.5-stable-08dcec0a-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"d7513ef1-b153-4d31-9421-e8195f692cc7" lastRebootReason:"NORMAL: First boot of device - at 2026-12-25T04:43:12.61117874Z" lastRebootTime:{seconds:1798173792 nanos:611178740} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1798173871 nanos:965920277} lastSucceeded:{seconds:1798173909 nanos:457090645} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true free:true dhcpType:4 subnet:"172.20.20.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.20.20.123" defaultRouters:"172.20.20.1" dns:{DNSservers:"10.16.16.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798173909 nanos:456961719}} usage:PhyIoUsageMgmtAndApps networkUUID:"50c7b538-441a-4c98-b058-8872d5386def" mtu:1500} ports:{ifname:"eth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"172.20.21.0/24" domainname:"test." proxy:{} macAddr:"1e:68:56:62:e1:30" IPAddrs:"172.20.21.42" defaultRouters:"172.20.21.1" dns:{DNSservers:"10.16.17.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1798173909 nanos:456987964}} usage:PhyIoUsageMgmtAndApps networkUUID:"b83ed29e-fa4c-43da-825a-de6869b3b4d0" cost:10 mtu:1500}} status:{version:1 key:"lastresort" timePriority:{} lastSucceeded:{seconds:1798173833 nanos:278816801} ports:{ifname:"eth0" name:"eth0" isMgmt:true free:true dhcpType:4 proxy:{} defaultRouters:"<nil>" dns:{} err:{timestamp:{seconds:1798173833 nanos:278649621}}} ports:{ifname:"eth1" name:"eth1" isMgmt:true free:true dhcpType:4 proxy:{} defaultRouters:"<nil>" dns:{} err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: interface eth1: no DNS server available" timestamp:{seconds:1798173800 nanos:503787273} severity:SEVERITY_ERROR}}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1798173861 nanos:392773752} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"\xac<5B\xf6\xc5\x04\xa6\x7f\xcbl>i\xec\xe6\xac\n\xa9T\xc7\xe2\x0c\xd8\x12\\6_@F\x16\x94j"} configItemStatus:{configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} appInstances:{uuid:"903cde22-5390-4b77-a08e-9588d71c507c" name:"failover-app" domainName:"903cde22-5390-4b77-a08e-9588d71c507c.1.1"} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1798173871 nanos:222072115} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

`TestPortFailover`'s Phase 1 check requires the live `ZInfoDevice.SystemAdapter.Status` to contain **exactly one** entry keyed `"zedagent"` (`matchSystemAdapterInfo(sa, 0, []string{"zedagent"})` in `evetest/tests/networking/bootstrap_test.go`) with no DPC error and both ports holding IPv4. Live evidence shows the device (first boot 04:42:39, config confirmed 04:44:40) actually converged quickly — the `zedagent` DPC succeeded by 04:45:09 with both eth0/eth1 up and error‑free — but the controller's `ZInfoDevice` snapshots during the test's 180s window (`04:44:40`–`04:47:40`) still carried **two** `SystemAdapter.Status` entries (`zedagent` *and* `lastresort`), so the predicate never matched. Live SSH taken after the pause confirms `/persist/status/nim/DevicePortConfigList/global.json` now has only the `zedagent` entry — `dpcmanager.compressDPCL()` did eventually drop the bootstrap `lastresort` DPC once `network.fallback.any.eth` defaulted to disabled and the controller DPC proved itself — but that compression, and its republish to the controller, happened only sometime after the test's deadline, not within it.

This is compounded by the same zedagent info-republish throttling documented in this run's `TestDNSFunctionality` failure (`live-investigation.md`): between 04:44:42 and the timeout, Adam only received one full `ZInfoDevice` (at 04:44:42, taken before the DPC even succeeded) plus NTP‑only partial reports at 04:46:11/04:47:21/04:48:21 — no fresh full report reflecting the compressed, single‑DPC state was ever pushed inside the budget. So this failure very plausibly shares the same underlying mechanism (zedagent not re‑publishing `ZInfoDevice` promptly after a real state change) as the earlier `TestDNSFunctionality` failure in this run, layered on top of a first‑boot‑specific race (the `lastresort` DPC lingering until compression catches up). The broker is lightly loaded (10% CPU, no swap), ruling out host contention. `TestPortFailover` does not appear in `live-ledger.md`, so this is not yet a previously-recorded recurring issue for this specific test — it would be a new (first-seen) entry, though mechanistically related to the known info-republish gap already tracked for `TestDNSFunctionality`.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x2fde26ae5b0
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (13% CPU, no swap), ruling out broker contention as a cause.

###### Root cause

This is the same long-standing, well-known `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, recurring in nearly every subsequent run (most recently yesterday, 2026-12-24/run #192, with the identical "mgmt path migrated to the gateway app" message). Live evidence confirms the identical mechanism: Phase 4 fetched config v3 at 05:18:08 (migrating `eth1` to static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` via the gateway app) and the test began its 180s wait at 05:18:12, timing out at 05:21:12. A live check of `/persist/status/nim/DevicePortConfigList/global.json` right after the pause shows `CurrentIndex: 1` is still pinned on the old fallback DPC, which fails with `eth0: "link not up"` / `eth1: "no DNS server available"`, while the new static DPC (index 0) fails separately with `"send via eth1 with src IP 10.60.20.5: context deadline exceeded"` — both management paths down simultaneously, exactly the long-documented pattern (eth1's address had already switched to the target `10.60.20.5/24` at the IP-interface level, but nim's reconciler hadn't yet promoted that DPC to `CurrentIndex`, so no successful controller contact — and thus no metrics POST — occurred inside the 180s budget).

This does not share a root cause with the earlier `TestDNSFunctionality` (zedagent info-republish/watch-gap) or `TestPortFailover` (DPC compression-vs-controller-republish race) failures already investigated in this run — it's the separate, independently well-known nim DPC-reconciler-vs-180s-timeout race for this specific test.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 3d4142a3-b914-467e-8aa3-f248b7af8035 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

I have enough evidence now — the key mechanism is already confirmed directly in the logs I pulled. This matches the known recurring pattern exactly.

**Root cause:** This is the identical, known recurring `TestAppVTPM` regression documented in the ledger continuously since 2026-12-19 (run #167), recurring on 2026-12-20, 2026-12-21, 2026-12-22, 2026-12-23, and 2026-12-24 — today is at least its **seventh** consecutive nightly occurrence, with the same underlying mechanism each time. Live device logs for app `3d4142a3-b914-467e-8aa3-f248b7af8035` confirm it exactly: `vtpm` logged `"TPM is available, starting SWTPM with state encryption"` at 04:36:24.847 immediately followed by `"SHA-256 PCR bank supported: false (TPM enabled: false)"` at 04:36:24.849, causing `domainmgr` to fatally log `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` at 04:36:24.924 — the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). Live SSH confirms `/persist/swtpm/tpm-state-3d4142a3-.../` exists with an empty `swtpm.log` and no `swtpm` process running, matching the test's assertion precisely. `evetest broker status` shows the host lightly loaded (9% CPU, no swap), ruling out resource contention. HEAD (`08dcec0a`) postdates all prior occurrences, so this remains the persistent TPM-probe-reliability/transient-read issue rather than a new regression — it does not share a root cause with any other suite in this run (no other suite has failed so far).

## [2026-12-24 -- 0.0.0-14.5-stable-47164c8a (run #192)](https://github.com/lf-edge/eve/actions/runs/51505178087)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/192/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

Live evidence confirms this is the known **"check-then-watch gap"** failure mode of `TestDNSFunctionality`, not a genuine networking defect:

- The test applied config and entered its 420s Phase‑1 wait at `04:16:59` (timeout at `04:23:59`), waiting for all four ports to have valid DNS and eth3 to show the expected DNS error.
- nim's logs show the device's actual `DeviceNetworkStatus` genuinely converged correctly and quickly: eth0/eth1/eth2 cleared their DNS errors and have been healthy since (`LastIPAndDNS` at `04:16:55`), while eth3 retained its intentionally-injected `"no DNS server available"` error — exactly the state the test wants. Live SSH to the still-paused device confirms this same good state now (`/run/nim/DeviceNetworkStatus/global.json`).
- But the controller-side `ZInfoDevice` snapshots (`adam-db/.../info/`) show the **last full `ZiDevice` report carrying the bad/error DNS state was sent at `04:16:46`** (right after config apply), followed only by `ZiNTPSources`-only partial reports at `04:18:13`, `04:19:23`, and `04:20:23` — no full `ZInfoDevice`/`DeviceNetworkStatus` republish at all during the test's window. The next full report (confirming the converged, correct state) wasn't sent until `04:25:02`, about 63s after the test's 420s budget expired. zedagent simply never re-published `ZInfoDevice` once it judged the port state "already reported," starving the test's `WatchDeviceInfo` channel even though the live device was already correct.
- `evetest broker status` shows the host at 19% CPU, 71% memory committed to VMs, no swap — not overloaded, ruling out environment contention as a contributing factor.

This is a **known, recurring issue**, first documented in the ledger on 2026‑12‑06 (run #110) as this exact mechanism, and recurring on 2026‑12‑14 (run #142), 2026‑12‑18 (run #162), and most recently 2026‑12‑20 (run #172) — today is at least its fifth occurrence of this specific variant. No other test failed in this run, so there's no shared-cause failure to correlate with, and no PR diff was supplied for a relatedness verdict.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x12faf66be150
to receive something.
```

##### Claude's conclusion

Host is healthy (6% CPU, no swap, ample memory/storage) — ruling out broker contention as a cause.

**Root cause:** This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since 2026-11-20 (run #29), recurring in nearly every subsequent run, and already seen once in this very run on 2026-12-22/23 (run #187, the ledger's top entry) with the identical "mgmt path migrated to the gateway app" message. Live evidence confirms the identical mechanism: Phase 4 fetched config v3 at 04:52:58 (migrating `eth1` to static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` via the gateway app) and the test began its 180s wait at 04:53:00, timing out at 04:56:00. A live check right after the pause shows the OS-level config still hasn't even converged — `eth1` is still on its old DHCP-leased `10.60.20.127/24`, not the target static `10.60.20.5` — and `/persist/status/nim/DevicePortConfigList/global.json` confirms `CurrentIndex: 1` is still pinned on the old fallback DPC, which itself is failing (`eth0: "link not up"`, `eth1: "no DNS server available"`), while the new static DPC (index 0) fails separately with `"send via eth1 with src IP 10.60.20.5: context deadline exceeded"` — both management paths down simultaneously, exactly the long-documented pattern. `evetest broker status` shows the host lightly loaded (6% CPU, no swap), ruling out environmental contention.

This does not share a root cause with the earlier `TestDNSFunctionality` failure in this run (a distinct zedagent info-republish/watch-gap issue, per `live-investigation.md`); it is the separate, independently well-known nim DPC-reconciler-vs-180s-timeout race.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 7f1e74c0-053c-475f-b22a-c8f88903628c found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is lightly loaded (19% CPU, no swap), ruling out resource contention. This is sufficient live evidence confirming the known pattern.

**Root cause:** This is the identical, known recurring regression documented in the ledger for 2026-12-19 (run #167), 2026-12-20, 2026-12-21, and 2026-12-22 — today (run #187→#188 timeframe, actually the next run after #187) is at least its sixth consecutive nightly occurrence. Live device logs confirm the exact same mechanism: `vaultmgr` reported `SHA-256 PCR bank supported: true` and unsealed the sealed disk key at 04:10:45, but `vtpm` then logged `SHA-256 PCR bank supported: false (TPM enabled: false)` at 04:11:40 when launching SWTPM for app `7f1e74c0-...`, causing `domainmgr` to fatally log `"Failed to setup vTPM ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` — the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). Live SSH confirms `/persist/swtpm/tpm-state-7f1e74c0-.../` exists but no `swtpm` process is running, matching the test's assertion exactly. `evetest broker status` shows the host lightly loaded (19% CPU, no swap), ruling out resource contention. HEAD is unchanged since the prior occurrences (`d57503677`..`47164c8a7`), so this remains a persistent TPM-probe-reliability/transient-read issue in the environment rather than a new code regression.

### TestStorageSuite: failure analysis

#### TestVolumes

##### Failure

```

Told to stop trying after 2.989s.
Stop waiting for: volume v-docker is created
Volume reports an error: Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(e2a36cee-0769-43ad-9a87-1200dff51824) error: Get(zedagent/DatastoreConfig) unknown key e2a36cee-0769-43ad-9a87-1200dff51824
uuid:"28b9c7db-a0a1-4253-add7-b992ce6ff563"  displayName:"v-docker"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1798086734  nanos:461427953}}  state:RESOLVING_TAG  volumeErr:{description:"Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(e2a36cee-0769-43ad-9a87-1200dff51824) error: Get(zedagent/DatastoreConfig) unknown key e2a36cee-0769-43ad-9a87-1200dff51824"  timestamp:{seconds:1798086734  nanos:494295443}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_CONTENT_TREE  entity_id:"3fd9b2bc-4c78-4d2b-8ad7-a0dbe1e42697"}  retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

Live evidence confirms the self-healing pattern exactly: `/run/zedagent/DatastoreConfig/e2a36cee-....json` is now fully populated (no error), and `VolumeStatus` for volume `28b9c7db-...` shows `State:110` (CREATED_VOLUME), `Error:""`, `Progress:100`, `CreateTime:04:32:31` — recovered within seconds of the error timestamp (04:32:14). The host/broker is lightly loaded (13% CPU, no swap), ruling out contention.

**Root cause:** This is the same known, recurring `DatastoreConfig` pubsub-propagation race documented extensively in the ledger — volumemgr's `lookupDatastoreConfig()` subscription to `zedagent/DatastoreConfig` momentarily lags behind zedagent creating the datastore object in the same initial config-apply batch, producing a transient "unknown key" error that self-heals within seconds (volume reaches `CREATED_VOLUME`/`Progress:100` shortly after). This exact `TestStorageSuite/TestVolumes`/`v-docker` signature is in the ledger from 2026-11-21 and recurring repeatedly since (most recently as `TestDatastoreSuite/TestContainerRegistry` on 2026-12-23, and directly as `TestVolumes`/`v-docker` multiple times prior) — this is at least its fourth-plus occurrence, a long-standing, harmless race that the test harness's `StopIf`-on-first-error pattern turns into a hard failure rather than tolerating the brief self-heal. No other suite failed in this run to correlate with. No PR diff was provided, so no relatedness verdict is given.

## [2026-12-23 -- 0.0.0-14.5-stable-47164c8a (run #187)](https://github.com/lf-edge/eve/actions/runs/51242767015)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/187/)

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Told to stop trying after 3.525s.
Stop waiting for: volume is delivered from the container registry
Volume reports an error: Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(02e8d82b-c8be-4265-b028-9f24c030bc58) error: Get(zedagent/DatastoreConfig) unknown key 02e8d82b-c8be-4265-b028-9f24c030bc58
uuid:"4cbee243-351b-454e-8ede-0b8361f2b220" displayName:"container-registry-test" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1798000279 nanos:962548766}} state:RESOLVING_TAG volumeErr:{description:"Found error in content tree container-registry-test-image attached to volume container-registry-test: lookupDatastoreConfig(02e8d82b-c8be-4265-b028-9f24c030bc58) error: Get(zedagent/DatastoreConfig) unknown key 02e8d82b-c8be-4265-b028-9f24c030bc58" timestamp:{seconds:1798000279 nanos:983709864} severity:SEVERITY_NOTICE entities:{entity:ENTITY_CONTENT_TREE entity_id:"7c80d96b-5411-40e4-8a7f-394e83e23289"} retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

This confirms the self-healed pattern exactly as in prior ledger entries: `DatastoreConfig/02e8d82b-...` is now fully present and the volume status shows `State:110` (CREATED_VOLUME), `Error:""`, `Progress:100` — fully recovered.

**Root cause:** This is the same known, recurring `DatastoreConfig` pubsub-propagation race documented repeatedly in the ledger (first on 2026-11-21, and recurring on `v-docker` multiple times through 2026-12-21/22). At config-apply time (04:31:16.616), volumemgr's `lookupDatastoreConfig(02e8d82b-...)` hit `unknown key` because its pubsub subscription to `zedagent/DatastoreConfig` hadn't yet received the datastore object zedagent had just created in the same initial config batch — the error logged once at 04:31:20.14 and self-healed moments later: the volume progressed DOWNLOAD_STARTED → LOADING → CREATING_VOLUME → CREATED_VOLUME by 04:31:38, and live inspection confirms `/run/zedagent/DatastoreConfig/02e8d82b-....json` is now fully populated and `VolumeStatus` for `4cbee243-...` shows `State:110`, `Error:""`, `Progress:100`. The test's 3.525s `StopIf`-style wait is simply too short to tolerate this harmless, self-healing race — this is the identical mechanism previously attributed to this same `TestContainerRegistry` test on 2026-12-19 and 2026-12-20 (in those runs on `v-docker`/other content trees), now recurring again. `evetest broker status` shows the host lightly loaded (16% CPU, no swap), ruling out host contention as a contributing factor. No PR diff was provided, so no relatedness verdict is produced.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3a6d1eb7ab60
to receive something.
```

##### Claude's conclusion

No other test in this run failed — this is isolated to `TestMgmtTrafficRoutedViaApp`. I have enough evidence for a conclusion.

**Root cause:** This is the DPC-reconciler-stall variant of `TestMgmtTrafficRoutedViaApp`, not a new bug. Live evidence: config v3 (migrating mgmt to the gateway app, eth1 static `10.60.20.5/24`, gateway `10.60.20.150`) was fetched at 04:52:09, after which nim's DPC got stuck in `DPC_FAIL_WITH_IPANDDNS` — eth0 reporting "link not up" (it had just been handed off as the network instance's bridged uplink) and eth1 reporting "no DNS server available" — so every zedagent POST (config/metrics/info/logs) failed for the rest of the test. The live `DeviceNetworkStatus` fetched just now shows the identical target config (eth1 = `10.60.20.5`, DNS `10.16.16.25`, gateway `10.60.20.150`) only reached `LastSucceeded` at 04:59:06 — about 7 minutes after the config fetch, well past the test's 180s/04:55:09 budget. `evetest broker status` shows the host lightly loaded (6% CPU, no swap), ruling out broker contention. This is the same long-standing, recurring issue the ledger documents continuously since 2026-11-20 (run #29), most recently with the exact same "mgmt path migrated to the gateway app" checkpoint and the same eth1/gateway-app config pattern on 2026-12-21 (run #177) — today's convergence (~7 min) is just slower than that prior occurrence (~3.5 min), but the mechanism (DPC reconciler outpacing the test's timeout) is identical. No other test failed in this run, so there's no shared-cause failure to correlate with.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.002s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 48f8a9d2-b55d-44f4-af4b-16a6fe9a99d6 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

This matches the exact same recurring pattern documented in the ledger for the past several nights. Confirmed root cause with live evidence; this is not a new issue.

**Root cause:** Identical to the known recurring regression first seen 2026-12-19 (run #167) and repeated on 2026-12-20, 2026-12-21, and 2026-12-22 — today (2026-12-23) is at least its fifth consecutive nightly occurrence. Live device logs confirm the exact same mechanism: `vaultmgr` unsealed the vault's disk key via the TPM at 04:18:52 ("sealed disk key present int TPM, about to unseal it" → "successfully unsealed"), but moments later when `vtpm` launched SWTPM for the test app at 04:21:08 it logged `"SHA-256 PCR bank supported: false (TPM enabled: false)"` — an inconsistent/transient read of the same TPM — causing `domainmgr` to fatally log `"Failed to setup vTPM for 48f8a9d2-...: ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"`, the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). Live SSH confirms `/persist/swtpm/tpm-state-48f8a9d2-.../` exists but no `swtpm` process is running, matching the test's assertion exactly. `evetest broker status` shows the host healthy (17% CPU, no swap), ruling out environment/resource contention. The vTPM commits at HEAD (`d57503677`..`47164c8a7`) are unchanged since the prior four occurrences, so this remains a persistent TPM-probe-reliability issue in the environment/firmware rather than a new code regression.

## [2026-12-22 -- 0.0.0-14.5-stable-47164c8a (run #182)](https://github.com/lf-edge/eve/actions/runs/50968022065)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/182/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.001s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app d9f2ce0c-7fe4-4fbb-885b-add7e1322c92 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is busy (43% CPU, 82% of memory assigned to VMs) but no swap used, so this isn't an environment/contention issue — the live logs give a direct, deterministic root cause.

**Root cause:** This is the same known regression first seen on 2026-12-19 (run #167), recurring on 2026-12-20 (run #172), 2026-12-21 (run #173), and now today — its fourth consecutive nightly occurrence. Live device logs confirm the identical mechanism: `vaultmgr` reported `"SHA-256 PCR bank supported: true"` and unsealed the vault's disk key via the TPM at 04:21:16, but moments later when `vtpm` launched SWTPM for the test app (`d9f2ce0c-...`) at 04:23:15 it logged `"SHA-256 PCR bank supported: false (TPM enabled: false)"` — an inconsistent/transient read of the same TPM — and `domainmgr` fatally logged `"Failed to setup vTPM ... failed to get SWTPM state encryption key: refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"`, the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). No SWTPM process was ever started for the app, matching the test's assertion failure exactly. The vTPM commits at HEAD (`d57503677`..`47164c8a7`) are unchanged since the prior three occurrences, so this remains a persistent environment/TPM-probe-reliability issue rather than a new regression — not a host-contention artifact (no swap despite the busy broker).

## [2026-12-21 -- 0.0.0-14.5-stable-47164c8a (run #177)](https://github.com/lf-edge/eve/actions/runs/50724920763)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/177/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x1d32330fb90
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (7% CPU, no swap), ruling out broker contention.

Root cause: this is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since 2026-11-20 (run #29), recurring in nearly every run since (most recently 2026-12-18/run #162 and 2026-12-16/run #152, with the same error signature "mgmt path migrated to the gateway app"). Live evidence confirms the identical mechanism: config v3 (static IP migration, eth1 → 10.60.20.5/24, gateway 10.60.20.150) was fetched at 04:45:33, and the controller's log (`adam-stdout`) shows device metrics POSTs stopped after 04:45:30 and did not resume until 04:49:01 — over 3 minutes after the switch and 28s past the test's 180s timeout at 04:48:33. The live `DeviceNetworkStatus/global.json` fetched post-pause confirms eth1 only reached `LastSucceeded` at 04:49:07, i.e. nim's DPC reconciler simply took longer to converge to the new static/gateway-app-routed config than the test's budget allowed, not a functional break in the app-routed management path. `evetest broker status` shows the host lightly loaded (7% CPU, no swap), ruling out environmental contention. This does not appear to share a root cause with the different "firewall restricted, check 1/2" variant of this same test seen yesterday (run #172) — today's failure is the earlier, classic DPC-convergence-timing variant. No PR diff was provided for this investigation.

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 2dc3f044-2543-4aae-95e1-041898dcfca1 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Confirms no SWTPM process is running, matching the test failure. Enough evidence gathered.

**Root cause:** This is the same regression documented in the ledger for run #167 (2026-12-19, first occurrence) and run #172 (2026-12-20, second occurrence). Live logs confirm the identical mechanism: `vtpm` logs `"SHA-256 PCR bank supported: false (TPM enabled: false)"`, and `domainmgr` fatally logs `"Failed to setup vTPM for 2dc3f044-...: ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` — the intentional refusal path added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). Live SSH confirms `/persist/swtpm/tpm-state-2dc3f044-.../` exists but no `swtpm` process is running for the app, matching the test's assertion failure exactly.

This is a known, recurring issue, now in its third consecutive nightly occurrence (2026-12-19 run #167 → 2026-12-20 run #172 → today's run #173), with the same device condition (sealed vault disk key + SHA-256 PCR bank probed unsupported) tripping the refusal path on every vTPM app launch. The vTPM commits at HEAD (`d57503677`..`47164c8a7`) remain unchanged since the prior occurrences, so this is a persistent environment/TPM-compatibility issue rather than a new regression. No PR diff was provided for this investigation.

## [2026-12-20 -- 0.0.0-14.5-stable-47164c8a (run #172)](https://github.com/lf-edge/eve/actions/runs/50578423837)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/172/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

Host is lightly loaded (10% CPU, 71% of memory assigned to VMs but no swap), ruling out broker contention as a contributing factor.

I have enough evidence to write the conclusion.

**Root cause:** This is the same known, recurring "check-then-watch gap" first documented in the ledger on 2026-12-06 (run #110), and seen again on 2026-12-14 (run #142) and most recently 2026-12-18 (run #162) — this is the third occurrence in the last week.

Live evidence matches the pattern exactly: the test reached its `config-applied` checkpoint and entered Phase 1's 420s wait at 04:27:20. The live device state is actually already correct and has been for most of the wait: `/run/nim/DeviceNetworkStatus/global.json` (fetched live, post-pause) shows eth0/eth1/eth2 with valid `DNSServers` and no `LastError`, while eth3 retains its expected, deliberately-injected `"...no DNS server available"` error — exactly the condition the test is waiting to observe. But the Adam controller's `adam-db` info snapshots show only **one** full `ZiDevice` report (carrying `DeviceNetworkStatus`) arriving at 04:27:35, just after the wait began, followed only by two `ZiNTPSources`-only reports at 04:28:35 and 04:30:45 — and then nothing further until well after the test's 420s timeout at 04:34:20. zedagent never re-published a full `ZiDevice`/`DeviceNetworkStatus` report once convergence happened, so the test's `WatchDeviceInfo` channel had nothing new to deliver within budget, even though polling the live device would have shown success throughout. `evetest broker status` confirms the host is lightly loaded (10% CPU, no swap), ruling out environmental contention.

This does not appear to be a new regression tied to the top-of-branch vTPM commits (`d57503677`..`47164c8a7`) — the failure mechanism is purely in zedagent's info-publish deduplication/watch-channel timing, unrelated to vTPM/SWTPM code paths, and this exact signature predates those commits in the ledger.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x1a6879e7b1f0
to receive something.
```

##### Claude's conclusion

**Root cause:** This is a different failure mode than the ledger's long-running `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall — Phase 4 (migrating mgmt traffic to the gateway app) actually succeeded quickly this run (`mgmt-via-app-active` checkpoint hit at 05:04:43, with a `/metrics` POST reaching Adam at that exact instant), so the timeout happened in Phase 5 while waiting for a fresh metric push after the firewall was restricted to only the gateway app's WAN IP.

Live inspection shows the actual cause: zedrouter's `ni-wan` network instance hit a `TCIngress/eth0` "Exclusivity flag on, cannot modify" reconcile error at 05:08:47 (right after the test's window), and critically, `ip link show`/`bridge link show` on the live device shows the gateway app's LAN-side vif `nbu2x1` has **no master** — it was never attached to the `eth1` bridge backing the `ni-lan` network instance, even though `NetworkInstanceStatus` claims `Activated:true` with no error. Since `nbu2x1` carries the gateway's IP `10.60.20.150` (per `IPAssignments`), this leaves it completely unreachable — confirmed by `ip neigh` showing ARP `FAILED` for `10.60.20.150` from the device, and direct pings to it timing out. With the gateway app's LAN interface effectively disconnected, EVE's management traffic (now restricted to route only through that app) had nowhere to go, so no metrics could reach the controller within the 180s budget.

This exact signature (same test, same "firewall restricted, check 1/2" failure point, same `nbu2x1`-unattached-from-bridge symptom, same TCIngress exclusivity-flag error) is a known, recurring issue first logged in the ledger on **2026-12-04 (run #100)** as a "genuine EVE/zedrouter network-instance-reconciler bug," and seen again with the same failure-point message on **2026-12-07 (run #115)** — this is at least its third occurrence. `evetest broker status` shows the host at 24% CPU with no swap, ruling out host contention. This does not share a root cause with this run's earlier `TestDNSFunctionality` failure (a distinct zedagent info-republish/watch-gap issue per `live-investigation.md`).

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 19c4e443-abeb-49e3-b840-45e7bf4c54a5 found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host is healthy (20% CPU, ample memory/storage), ruling out environment contention as a cause.

###### Root cause

This is a repeat of the exact same regression documented in the ledger yesterday (2026-12-19, run #167). Live evidence confirms the identical mechanism: `vtpm` logs `"SHA-256 PCR bank supported: false (TPM enabled: false)"`, `vaultmgr` logs show this device has a TPM-sealed vault disk key (`"sealed disk key present int TPM, about to unseal it"`), and `domainmgr` then fatally logs `"Failed to setup vTPM for 19c4e443-...: ... refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` — exactly the refusal path intentionally added in `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails"). Live SSH confirms `/persist/swtpm/tpm-state-19c4e443.../` exists but no SWTPM process was ever started, matching the test's failure signature.

This is a known, recurring issue dating from yesterday's run #167 (not newly introduced today) — the top-of-branch vTPM commits (`d57503677`, `3f1d28aad`, `8a8b68a4f`, `8aa33632d`, `47164c8a7`) are still at HEAD (confirmed via `git log`), so the same device/TPM condition (sealed vault key + SHA-256 PCR bank probed as unsupported) continues to trip the new refusal path on every vTPM app launch. No PR diff was provided for this investigation.

## [2026-12-19 -- 0.0.0-14.5-stable-47164c8a (run #167)](https://github.com/lf-edge/eve/actions/runs/50440712189)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/167/)

### TestSecuritySuite: failure analysis

#### TestAppVTPM

##### Failure

```

Timed out after 120.000s.
The function passed to Eventually failed at /evetest/tests/security/vtpm_test.go:187 with:
no SWTPM process for app 19d8a90b-3a55-46d6-960c-0ad4046aed4d found on the host: SWTPM_OWNER=none
STATE_ENCRYPTED=false

Expected
    <string>: SWTPM_OWNER=none
    STATE_ENCRYPTED=false
    
not to contain substring
    <string>: SWTPM_OWNER=none
```

##### Claude's conclusion

Host looks healthy (13% CPU, plenty of memory free) — environment is not the cause. The decisive evidence is the domainmgr error log itself.

###### Root cause

This is a genuine regression from the top-of-branch vTPM commits, not an environment or flakiness issue. Live evidence from the device logs:

- `vaultmgr`: `"neither legacy nor sealed disk key present, generating a fresh key"` then `"sealed disk key present int TPM, about to unseal it"` — the device's vault key is sealed to the TPM.
- `vtpm`: `"SHA-256 PCR bank supported: false (TPM enabled: false)"` — the new probe (from `8aa33632d`/`47164c8a7`) reports no SHA-256 bank.
- `domainmgr` (the actual fatal error, otherwise swallowed as only a log entry): `"Failed to setup vTPM ... failed to get SWTPM state encryption key : refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key"` — exactly the new refusal path added in `3f1d28aad` (`FetchLegacyVaultKey`).

On the host, `/persist/swtpm/tpm-state-19d8a90b.../swtpm.log` is empty and no `swtpm` process exists for the app, confirming SWTPM was never launched — domainmgr just logged the error and booted the domain without a TPM device, matching the test file's own doc comment about this exact failure mode. Since `3f1d28aad` ("vtpm: fail a launch when the PCR bank probe fails") intentionally made the vTPM launch refuse (rather than silently fall back) whenever the TPM reports no SHA-256 bank but already holds a sealed disk key, this device (TPM has a sealed vault key but the SHA-256 PCR-bank probe reads as unsupported) now hits that refusal on every vTPM app launch. This isn't in the ledger (no prior vtpm/SWTPM entries), so it's new, and it directly traces to the series of commits (`d57503677`, `3f1d28aad`, `8a8b68a4f`, `8aa33632d`, `47164c8a7`) at the tip of this branch.

## [2026-12-18 -- 0.0.0-14.5-stable-d5577c4f (run #162)](https://github.com/lf-edge/eve/actions/runs/50221301077)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/162/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

This matches exactly what I found live. I have enough to write the conclusion.

###### Root cause

This is the same known, recurring "check-then-watch gap" first documented in the ledger on 2026-12-06 (run #110), and seen again multiple times since. The live device state is actually fully correct and has been since early in the test: pillar logs show eth0/eth1/eth2's transient `"no suitable IP address available"` errors clearing by 04:27:46, just ~9s after the config-applied checkpoint at 04:27:37, while eth3 retains its expected (deliberately injected) `"...no DNS server available"` error, and the live `ZInfoDevice` snapshot (fetched just now via `evetest eve info -t`) shows exactly the expected DNS-server sets on all four ports with the DPC healthy — precisely the condition Phase 1's `Eventually` is waiting for.

The problem is on the publish side, not the device state: the Adam controller log (`adam-stdout`) shows the device's `/info` (ZInfoDevice) POSTs arrived in a burst ending at 04:27:48 — right as config settled — and then only **once** more inside the entire 7-minute wait window (04:27:52–04:34:52): a single POST at 04:31:28. No further `/info` push arrived until 04:37:28, three minutes after the test had already timed out and paused. zedagent evidently didn't re-publish `ZInfoDevice`/`DeviceNetworkStatus` once it judged the state "unchanged," so `WatchDeviceInfo`'s channel had no further satisfying message to deliver within the budget, even though polling the live device would have shown success the whole time.

This does not appear related to the SDN tunnel teardown noise from the previous test at the very start of the log (expected, harmless) and there's no PR diff provided for this run, so no relatedness judgment is needed. This is a known, recurring issue (ledger entries from 2026-12-06, and several similar "stale watch" or DNS-convergence races since), not a new regression.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x394d977fcfc0
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (9% CPU, no swap, 72% memory committed but plenty free), ruling out broker contention.

###### Root cause

**Known, recurring issue — not related to the earlier `TestDNSFunctionality`-type failures in this run.** This is the same long-standing `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, recurring on nearly every subsequent run (11-30, 12-01, 12-03, 12-06, 12-07, 12-13, 12-14, 12-15, and most recently just 2 days ago, 2026-12-16/run #152).

Live evidence matches the pattern exactly: `gotest.json` shows config v3 (migrating `eth1` to the static `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` for the gateway-app mgmt path) was fetched at 05:09:28, and the test then waited 180s for a fresh metrics push until timing out at 05:12:28. A live SSH check right now (after the pause) shows `/persist/status/nim/DevicePortConfigList/global.json` still pinned on `CurrentIndex: 1` (the old DHCP-fallback DPC), with the new static DPC (index 0) failing `"All attempts to connect to adam.evetest:443/... send via eth1 with src IP 10.60.20.5: context deadline exceeded"` while the fallback DPC fails because `eth0` reports `"link not up"` — both management ports down simultaneously. Live `ip addr`/`ip route` confirm `eth1` is still on its old DHCP-leased address `10.60.20.127/24`, never switched to the static `10.60.20.5`, and pinging the intended gateway `10.60.20.150` gets 100% packet loss — i.e. nim's reconciler hasn't promoted the new DPC within the test's 180s budget, the identical mechanism seen in every prior occurrence.

This does not share a root cause with the `TestDNSFunctionality` watch-gap issue noted in `live-investigation.md` for an earlier failure in this same run (that one involves zedagent failing to re-publish `ZInfoDevice` despite correct device state; this one is a genuine DPC-reconciler convergence delay). No PR diff was supplied for this investigation.

## [2026-12-16 -- 0.0.0-14.5-stable-39f5d328 (run #152)](https://github.com/lf-edge/eve/actions/runs/49714580617)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/152/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3cbc689c8c40
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, recurring on nearly every run since (2026-11-30, 12-01, 12-03, 12-06, 12-07, 12-13, 12-14, and again yesterday 12-15/run #147) — the exact same test, same error signature, same mechanism each time.

Live evidence confirms the identical pattern: at 04:44:47 the device fetched config v3 (the new static DPC migrating `eth1` to `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` via the gateway app), then the test waited 180s for a fresh metrics push. Live SSH right now shows `/run/nim/DeviceNetworkStatus/global.json` still pinned on `CurrentIndex: 1` — the old DHCP fallback DPC — with `eth0: "link not up"` and `eth1: "no DNS server available"` (eth1 is still on its DHCP-leased address `10.60.20.127`, never switched to the static `10.60.20.5`). Pinging the intended gateway `10.60.20.150` from the device fails (100% loss), confirming the new static DPC (index 0) never got promoted within the test's window — nim is still cycling through connectivity tests on the stale fallback config rather than having converged to the gateway-app-routed path. `evetest broker status` shows the host lightly loaded (10% CPU, ample free memory/swap/storage, 7 sessions), ruling out broker contention. This is the well-known "nim DPC reconciler outruns the test's 180s wait while both management ports are briefly unusable" signature.

## [2026-12-15 -- 0.0.0-14.5-stable-39f5d328 (run #147)](https://github.com/lf-edge/eve/actions/runs/49459467229)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/147/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x9601b19f420
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (8% CPU, ample free memory/storage), ruling out broker contention. This confirms the pattern matches exactly what's in the ledger.

No PR diff was given for this investigation, so no relatedness verdict is needed. Here's the conclusion:

**Root cause:** This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, recurring repeatedly since, and most recently just yesterday (2026-12-14, run #142). Live evidence matches the exact same mechanism: `gotest.json` shows the test fetched the mgmt-migration config (version 3) at 04:39:31 and began its 180s wait; live SSH into the device now shows `/persist/status/nim/DevicePortConfigList/global.json` still pinned on `CurrentIndex: 1` — the old DHCP-based DPC, which is failing because `eth0` reports `"link not up"` and `eth1` reports `"no DNS server available"` — while the new DPC (index 0, the static `eth1` config `10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25` needed for the gateway-app mgmt path) is stuck failing with `"All attempts to connect to adam.evetest:443/... send via eth1 with src IP 10.60.20.5: context deadline exceeded"`. `evetest broker status` shows the host essentially idle (8% CPU, ample free memory/swap/storage), ruling out host contention as a contributing factor. This is the identical "nim DPC reconciler converges correctly at the OS level but outruns the test's 180s wait while both management ports are briefly down" signature seen in every prior occurrence in the ledger (2026-11-20, 11-30, 12-01, 12-03, 12-06, 12-07, 12-13, 12-14). No PR diff was supplied for this investigation, so no relatedness verdict applies.

## [2026-12-14 -- 0.0.0-14.5-stable-39f5d328 (run #142)](https://github.com/lf-edge/eve/actions/runs/49209165754)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/142/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

Live inspection shows `TestDNSFunctionality` is the same known, recurring flake first documented in the ledger as a "check‑then‑watch gap" on **2026‑12‑06** (run #110): the device's actual network/DNS state converges quickly and correctly, but the harness's `WatchDeviceInfo` channel never receives a fresh `ZInfoDevice` push to notice it within the 420s budget.

Concrete evidence from this run:
- Per-port `DeviceNetworkStatus` on the live device (`/run/nim/DeviceNetworkStatus/global.json`) is already fully correct: eth0/eth1/eth2 have valid `DNSServers` and no `LastError`, eth3 shows the expected (deliberately injected) `"no DNS server available"` error — exactly the condition the test is waiting for.
- Pillar logs show the transient `"no DNS server available"` errors on eth1/eth2 cleared by **04:12:09.6**, i.e. within ~12s of the test entering Phase 1 at 04:12:22 — well inside the 420s budget.
- But the Adam controller's `adam-db` info snapshots for this device show only **one** full `ZiDevice` report (carrying `DeviceNetworkStatus`), sent at **04:12:10 — before** the test subscribed (Phase 1 started at 04:12:22). Every subsequent info push during the entire 420s wait (04:12:46, 04:13:46, 04:15:56, 04:17:06) is a `ZiNTPSources`-only report; zedagent never resent a `ZiDevice`/network-status report after the ports converged, so the test's channel had nothing new to receive and `ReceiveMatcher` timed out even though the real device state had long been correct.
- `evetest broker status` shows the host is not overloaded (10% CPU, load 11–13/96 CPUs, plenty of free memory/swap/storage), ruling out broker contention as a contributing factor.

This does not share a root cause with this run's `TestStaticIPv4Only`/`TestDHCPIPv4Only` (not investigated here) — it's a distinct mechanism from the other `TestDNSFunctionality` variants in the ledger (stale >3-nameserver resolv.conf truncation, DHCP-lease-never-obtained on eth1, DPC-migration lag). It is the **same recurring issue** first identified on 2026-12-06 (run #110) where zedagent's de-duplication suppresses re-publishing `DeviceNetworkStatus` once the port state is deemed unchanged in substance, starving the test's event-driven wait even though polling the live device would show success. No PR diff was supplied, so no relatedness verdict applies.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x215c69f9dc70
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same long-standing, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)** and recurring repeatedly since (2026-11-30, 2026-12-01, 2026-12-03, 2026-12-06, 2026-12-07, and again just yesterday 2026-12-13/run #137). Live evidence matches the pattern exactly: `gotest.json` shows the test began its 180s wait at 04:48:03 — the same instant zedagent computed the new DPC migrating `eth1` to a static config (`10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`, the gateway app's LAN IP, for Phase 4's mgmt-path migration). By the 04:51:03 timeout, `/persist/status/nim/DevicePortConfigList/global.json` still showed `CurrentIndex: 1` (the old DHCP-based DPC), with the new DPC (index 0) stuck failing `"All attempts to connect to adam.evetest:443/... send via eth1 with src IP 10.60.20.5: context deadline exceeded"` and the fallback DPC failing because `eth0` reports `"link not up"` — i.e. both management ports down at once, nim unable to fall back. A follow-up live SSH check (just now) shows the OS-level config had already converged correctly (`eth1` has `10.60.20.5/24`, correct default route via `10.60.20.150`, `/etc/resolv.conf` has `nameserver 10.16.16.25`), but nim's own connectivity/reconciler state hadn't caught up yet — the classic "reconciler converges correctly but outruns the test's 180s wait" signature seen in every prior occurrence. `evetest broker status` shows the host at only 7% CPU (72% of memory committed to VMs but no swap), not overloaded enough to explain a multi-minute stall. This does not share a root cause with this run's earlier `TestDNSFunctionality` failure (that one was a benign test-harness watch-gap with correct live state, a distinct mechanism per `live-investigation.md`); this is the well-known recurring nim DPC-reconciler lag instead.

## [2026-12-13 -- 0.0.0-14.5-stable-39f5d328 (run #137)](https://github.com/lf-edge/eve/actions/runs/49064344481)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/137/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x26378280ba40
to receive something.
```

##### Claude's conclusion

Host is lightly loaded (4% CPU, plenty free memory/storage, only 2 sessions), ruling out broker contention as a cause.

**Root cause:** This is the same known, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, and recurring repeatedly since (2026-11-30, 2026-12-03, 2026-12-06, 2026-12-07, and others). Live device logs show the identical mechanism: nim computed the new static DPC for eth1 (`10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`, migrating mgmt traffic to the gateway app) by 04:34:59, and by the time of the test's 180s timeout the OS-level config had actually already been applied (live SSH confirms `/etc/resolv.conf` has `nameserver 10.16.16.25` and `eth1` carries `10.60.20.5/24`), yet nim's own connectivity test kept failing with `"All attempts to connect to adam.evetest:443/... ping failed: send via eth1 with src IP 10.60.20.5: context deadline exceeded"` through at least 04:39:05 — well past the test's wait budget — while `CurrentIndex` stayed pinned on the older DHCP-based DPC (index 1, `DPC_IPDNS_WAIT`, reporting `eth0: link not up`). This is the same "nim DPC reconciler converges correctly but outruns the test's 180s wait" pattern seen every prior occurrence in the ledger — only this time, as of my live check, it is still actively retrying/failing rather than having already flipped to `DPC_SUCCESS`, consistent with the "still failing at investigation time" variant also noted in the ledger (e.g. the 2026-11-30 entry). `evetest broker status` shows the host essentially idle (4% CPU, ample free memory/swap/storage), ruling out host contention as a contributing factor. No PR diff was supplied for this investigation, so no relatedness verdict is given.

## [2026-12-11 -- 0.0.0-14.5-stable-39f5d328 (run #125)](https://github.com/lf-edge/eve/actions/runs/48709928248)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/125/)

### TestAppNICsSuite: failure analysis

#### TestAppNICsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

**Root cause:** This is a pure infrastructure/networking failure, not an EVE or test-logic bug. The harness died 20 seconds into startup (Adam/image-server came up fine at 04:09:21, failure fired at 04:09:41) while trying to reach the evetest-broker's gRPC endpoint at `10.208.13.88:50221`, with "No EVE devices found" confirming no VM was ever provisioned. Live `evetest broker status` and `evetest status`, run right now (minutes after the pause), reproduce the identical `dial tcp 10.208.13.88:50221: i/o timeout` error, showing this broker host is still unreachable from the runner rather than having been a transient blip. The ledger has one prior broker-side infrastructure failure (2026-11-20/21, run #29-34), but that was a different broker host (`10.208.13.244`) failing with "no space left on device" during image build/pull — a disk-exhaustion symptom, not a network-unreachable one — so this specific "can't dial the broker's control port" failure mode hasn't been seen before and isn't a known recurring issue. There's only one test in this run so far, so there's no other failure in this run to share a cause with. No PR diff was supplied for this investigation, so no relatedness judgment is given.

### TestAppRoutingSuite: failure analysis

#### TestAppRoutingSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

I have enough evidence now.

**Root cause:** This failure is purely infrastructure-level and occurred before any EVE device or SDN was provisioned. `evetest.Init()` (harness.go:919) failed trying to open the initial gRPC connection to the broker at `10.208.13.88:50221`, timing out after ~20s (`i/o timeout` dialing TCP). Live confirmation: running `evetest status`/`evetest broker status`/`evetest sdn status` right now, minutes later, reproduces the exact same `dial tcp 10.208.13.88:50221: i/o timeout` / "connection error" — so the broker is still unreachable, not a transient blip — and `evetest eve info` confirms "no EVE devices are currently onboarded" while `evetest sdn status` reports "SDN client is not initialized," proving no device/SDN work ever started for this suite. This is unrelated to `TestAppRoutingSuite`'s own networking logic (no NI/route/DPC activity ever began) and does not share a root cause with any EVE-side failure in this run. Checking the ledger, no prior entry shows this specific "failed to connect to the broker ... i/o timeout" signature — the closest related entries involve a *different* broker host (`10.208.13.244`) running out of disk space during image pulls, which is a distinct failure mode — so this appears to be a new/first-seen broker-unreachable issue, likely the broker host at `10.208.13.88` being down, network-partitioned, or overloaded enough to refuse new connections.

### TestAppsSuite: failure analysis

#### TestAppsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No device or SDN artifacts exist, confirming nothing ever got provisioned — the failure occurred purely at broker-connection time.

**Root cause:** This failure occurred during harness `Init`, ~20s after startup (04:09:19→04:09:39), before any EVE device or SDN was ever created — `evetest status` shows "No EVE devices found" and the artifact directory has no device/SDN logs at all, only the locally-started Adam controller. Live reproduction just now confirms the broker is still completely unreachable: both `evetest status` and `evetest broker status` fail with the identical `dial tcp 10.208.13.88:50221: i/o timeout`, meaning this isn't a stale/transient blip from the original run but an ongoing network-path or broker-host outage to `10.208.13.88:50221`. This is a pure infrastructure/connectivity failure to the shared evetest-broker (which hands out device VM resources for CI), not an EVE or test-code issue — there's no device state to investigate since nothing was ever provisioned. I searched `live-ledger.md` for any prior broker-connection timeout and found none; this specific failure mode (broker unreachable) has not been logged before, so it looks like a new, currently-ongoing infrastructure incident rather than a recurring known issue.

### TestControllerFaultsSuite: failure analysis

#### TestControllerFaultsSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened at harness `Init()` (`harness.go:919`), roughly 20 seconds after the suite started, before any EVE device was ever created — `evetest status` currently still reports "No EVE devices found," and the adam-db directory has no device/onboard entries. This is a pure broker-connectivity failure, not an EVE-device or test-logic bug: the evetest harness tried to reach the evetest-broker (the service that provisions device VMs) at `10.208.13.88:50221` and got a TCP dial timeout.

Live confirmation: `evetest status` and `evetest broker status`, run right now against the paused instance, both still fail with the identical error — `dial tcp 10.208.13.88:50221: i/o timeout` — so the broker is still unreachable live, not just transiently at startup. Since no device VM exists, there are no device/SDN logs to correlate against, and nothing in the artifact directory beyond the Adam controller starting up and immediately failing.

This is a new failure mode — `live-ledger.md`'s most recent entry is 2026-12-08 (run #120), and across the whole ledger there is no prior occurrence of a broker-unreachable/dial-timeout failure (the only "dial tcp" hits are unrelated substrings inside raw device-info dumps from earlier DNS-test failures). So this does not share a root cause with any earlier logged failure and isn't a known/recurring issue — it looks like an infrastructure/broker-host problem (network partition, broker process down, or broker host overloaded) rather than anything in the EVE or test code itself. No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestDeviceConnectivitySuite: failure analysis

#### TestDeviceConnectivitySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Nothing further there. The failure occurred entirely in harness setup — dialing the broker — before Adam/EVE images or devices were touched, consistent with a pure connectivity/availability problem with the broker host itself rather than anything EVE-related.

###### Root cause

This failed before any EVE device, SDN, or image provisioning occurred — the harness never got past dialing the evetest-broker itself. The gRPC servers came up fine at 04:09:15, but 20s later (04:09:35) the dial to the broker at `10.208.13.88:50221` failed with `i/o timeout` (not connection-refused, which would indicate the broker process was simply down — a timeout points to the broker host/network being unreachable or not responding at the TCP level). Live confirmation: `evetest status`, `evetest broker status`, `evetest eve info`, and `evetest sdn status` all still fail or report nothing provisioned right now, and `evetest broker status` itself can't reach the broker to show host load — so I can't corroborate via CPU/memory/swap on that side as I could in prior ledger entries.

This is a different broker host and a different failure signature than anything in the ledger: earlier broker-related entries involved a separate broker at `10.208.13.244:50221` failing with "no space left on device" during image build/pull, while this one is `10.208.13.88:50221` timing out at the network/transport level before any work was attempted. No match for this IP or "i/o timeout" pattern appears anywhere in the ledger, so this looks like a new, distinct infrastructure issue — likely the broker host at `10.208.13.88` being down, unreachable, or network-partitioned from this runner — rather than a recurrence of a known flake or an EVE/pillar code defect.

### TestDiagSuite: failure analysis

#### TestDiagSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Broker connectivity confirmed still down live, minutes after the original failure, with identical symptoms — not a one-off blip.

###### Root cause

`TestDiagSuite` never got past harness initialization: the gRPC dial to the evetest-broker at `10.208.13.88:50221` timed out after 20s (`harness.go:919`, 04:18:23→04:18:43), before any Adam config, EVE device, or SDN was ever created by this suite — `evetest status` confirms "No EVE devices found" and `evetest sdn status` reports "SDN client is not initialized" because that code path was never reached. Re-running `evetest broker status` and `evetest status` live, several minutes after the original failure, reproduces the exact same `dial tcp 10.208.13.88:50221: i/o timeout` error, showing the broker is still unreachable now, not just transiently at test start. A TCP dial `i/o timeout` (rather than "connection refused") typically means packets to that host/port are going unanswered — consistent with the broker host itself being down, unresponsive, or network-partitioned from this runner, rather than the broker process having cleanly exited.

This is a different failure signature from anything in the ledger: prior broker-related failures (2026-12-08, run #120 entries around image build/pull) were disk-exhaustion (`no space left on device`) on a *different* broker host (`10.208.13.244:50221`), not network unreachability. I found no prior ledger entry matching this exact broker-host-unreachable/`i/o timeout` pattern, so this appears to be a new issue rather than a recurring known one. Since the harness never created an EVE device or SDN instance for this run, there's no device-side evidence to correlate — the problem is squarely on the broker/host-infrastructure side, outside what `evetest eve`/`evetest sdn` can inspect.

### TestHardwareSuite: failure analysis

#### TestHardwareSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This failure happened at harness startup, before any EVE device was ever created (`evetest status` confirms "No EVE devices found"), while the harness was trying to request a device VM from the remote evetest-broker at `10.208.13.88:50221`. The gRPC dial failed with a TCP `i/o timeout` after ~20s, and retrying `evetest broker status` live just now reproduces the exact same hang/timeout — the broker host is still unreachable right now, not just at the moment of the original failure. Adam (the local controller) itself started up fine on the runner (`adam-stdout` shows it listening normally at 04:08:43), so this is purely a network/connectivity problem to the external broker infrastructure, not an EVE or test-logic bug.

This is not a shared root cause with any other failure in this run (it's the only test that ran so far). Checking `live-ledger.md`, the only other broker-connectivity-related entries reference a *different* broker host, `10.208.13.244:50221`, and a different failure mode (disk-space exhaustion during image build/pull, not a network timeout). There is no prior occurrence of `10.208.13.88` or of this specific "i/o timeout dialing the broker" symptom anywhere in the ledger (which covers runs back through 2026-11-20), so this looks like a new, previously-unseen infrastructure issue — likely the broker host `10.208.13.88` being down, unreachable, or network-partitioned from this runner — rather than a known/recurring problem.

No PR diff was supplied for this investigation, so no relatedness verdict is produced.

### TestLPSSuite: failure analysis

#### TestLPSSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

This is not an EVE or test bug — it's an infrastructure failure where the evetest harness could never reach its assigned broker at all. The suite failed within the first 20 seconds of startup, at `harness.go:919` inside `evetest.Init()`, before any EVE device, SDN, or VM was ever provisioned (`evetest status` confirms "No EVE devices found"). Re-running `evetest status` and `evetest broker status` live against this same instance reproduces the identical error right now: `dial tcp 10.208.13.88:50221: i/o timeout` — a pure network-level dial timeout (not a TLS/auth/application error), meaning the broker host is simply unreachable from this runner, not misbehaving.

This differs from every broker-related entry in `live-ledger.md`: those all involve a *different* broker host (`10.208.13.244:50221`) running out of disk space during image build/pull (`TestEVEUpgradeKVMtoKVM*` on 2026-12-01/run #85), which is a distinct failure mode (RPC succeeds, then a build step fails) from this run's complete inability to even dial the broker. I found no prior ledger entry matching this exact "failed to connect to the broker ... i/o timeout" signature, so this looks like a new/first-seen occurrence, likely a network partition, routing issue, or the `10.208.13.88` broker host itself being down/unreachable, rather than a recurring known issue. Since no EVE device or SDN was ever created, there's nothing device-side to correlate this with.

### TestPcibackErrorSuite: failure analysis

#### TestPcibackErrorSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

No prior entry in the ledger matches this exact "i/o timeout dialing the broker" signature — that earlier one was a different broker host (10.208.13.244) failing with disk space exhaustion, not a network timeout.

**Root cause:** The suite failed before any EVE device was ever created (`evetest status` confirms "No EVE devices found") — the harness aborted 20 seconds in because it couldn't reach its evetest-broker gRPC endpoint at `10.208.13.88:50221`. This isn't a stale/transient blip: running `evetest broker status` live right now reproduces the identical error (`dial tcp 10.208.13.88:50221: i/o timeout`), confirming the broker at that address is still unreachable from this runner at the time of investigation, not just at test start. Since nothing device/SDN-side ever got provisioned, there's no EVE or test-logic evidence to inspect — this is purely a broker-host/network-reachability problem (broker down, network partition, or firewall change), distinct in signature and host from the one broker-related ledger entry (`10.208.13.244`, which was disk exhaustion, not a connection timeout). Unable to determine the deeper cause (broker crash vs. network issue) without access to the broker host itself.

### TestPortScanSuite: failure analysis

#### TestPortScanSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

`TestPortScanSuite` never got as far as provisioning any EVE device — the failure happened inside harness `Init()` (`harness.go:919`) just 20 seconds after Adam/image-server startup, while trying to dial the **evetest-broker** itself at `10.208.13.88:50221`, with a plain gRPC `i/o timeout`. Live investigation confirms this isn't a stale/transient blip: right now, both `evetest status` and `evetest broker status` independently fail against that same `10.208.13.88:50221` address with the identical `i/o timeout` error, and `evetest status` reports "No EVE devices found" — meaning the broker host is currently unreachable from this session too, not just at test time. Since no device or SDN was ever created (the failure predates any VM provisioning), there's nothing EVE-side to inspect; this is purely an infrastructure/network connectivity problem to the broker host.

This is a different broker than the one in the only ledger entries mentioning connectivity (10.208.13.244, a disk-exhaustion case) — I found no prior entry in `live-ledger.md` matching this broker address or this "failed to connect to the broker ... i/o timeout" failure mode, so this looks like a new/first-seen issue rather than a known recurring one. No other suite failures exist in this run to share a root cause with, since this was the only test that ran.

### TestStorageSuite: failure analysis

#### TestStorageSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

Confirmed: the broker at `10.208.13.88:50221` is still unreachable now, several minutes after the original failure, across repeated independent attempts — Adam itself started fine locally, so this is purely a connectivity/availability problem with the separate remote broker host, not anything in this test's own containers or EVE device (none was ever created, consistent with `evetest status` showing "No EVE devices found").

###### Root cause

The suite failed at the very first step — dialing the evetest-broker RPC endpoint at `10.208.13.88:50221` — before Adam, SDN, or any EVE device were ever provisioned on the device side (`evetest status` confirms "No EVE devices found"). This was a hard 20-second dial timeout (04:17:56 → 04:18:16, matching Go's default gRPC dial timeout), not a one-off blip: I independently re-ran `evetest broker status` live, several minutes after the failure, and it hit the exact same `dial tcp 10.208.13.88:50221: i/o timeout` error twice in a row — so the broker host is still unreachable right now, pointing to a sustained network/host-level outage on that specific broker (down, crashed, or partitioned) rather than a transient timing race. This is the only test in this run, so there's no other failure in the run to share a cause with. I found no prior ledger entry with this exact "failed to connect to the broker ... i/o timeout" signature — the closest precedent is the 2026-11-20 (run #29) broker-disk-exhaustion failures, but those were `no space left on device` errors on a *different* broker host (`10.208.13.244`), a distinct failure mode, so this does not appear to be a previously known/recurring issue.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNetworkInstanceSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

This confirms the broker at 10.208.13.88:50221 remains entirely unreachable even now, still failing even the broker-status RPC itself (not just the test-specific device/SDN calls) — consistent persistent network-level outage rather than a transient blip.

###### Root cause

The failure happened in harness `Init()` (`harness.go:919`), 20 seconds after the test started, before any EVE device or SDN was ever provisioned — `evetest status` shows "No EVE devices found," `evetest eve info`/`ssh` report "no EVE devices are currently onboarded," and `evetest sdn ssh` timed out during the SSH banner exchange. Even `evetest broker status` itself — which talks directly to the broker, independent of this specific test — fails with the identical `dial tcp 10.208.13.88:50221: i/o timeout`, both at the time of failure and when retried live minutes later. This points to a network-level outage or unreachability of the broker host `10.208.13.88` itself (or the gRPC listener on it), not an EVE/test-code bug — nothing device- or SDN-related ever got far enough to run. This specific "harness can't reach the broker" failure mode does not appear anywhere in `live-ledger.md`, so it is not a known/recurring issue — it's new, and unrelated to the `TestAccessVLANs`/NI-convergence-race entries previously logged under this same suite name.

### TestTelemetrySuite: failure analysis

#### TestTelemetrySuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

This is as expected — adam started fine locally; nothing beyond this point since the broker connection never succeeded.

###### Root cause

This test never got as far as creating an EVE device or SDN: the harness started its local services fine (gRPC server, Adam controller, image/OCI/SFTP/TFTP servers, all at 04:08:40) but then hung for the full 20s dial timeout trying to reach the **evetest-broker** at `10.208.13.88:50221`, failing with `transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout` at `harness.go:919` inside `evetest.Init()` — i.e. during harness bootstrap, before any device or SDN was provisioned. This matches the earlier message that "EVE device(s) and SDN are still live" loosely, but in practice `evetest status` reports "No EVE devices found," confirming nothing was ever created. Live checks just now (`evetest broker status`, `evetest status`) both still fail with the identical `i/o timeout` dialing that same broker address, showing this is an ongoing/persistent broker-side or network-path outage, not a one-off blip that already cleared. I found no prior ledger entry mentioning a broker dial timeout or connection failure of this kind (`grep` for "broker at", "dial tcp", "i/o timeout", "Unavailable" returned nothing) — all previous entries are about live-device DPC/DNS reconciler stalls — so this is a new failure mode, not a recurrence of a known issue, and it looks like an infrastructure/broker-reachability problem rather than anything in EVE or the test itself.

### TestUpgradeSuite: failure analysis

#### TestUpgradeSuite

##### Failure

```
failed to connect to the broker at 10.208.13.88:50221: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 10.208.13.88:50221: i/o timeout"
```

##### Claude's conclusion

###### Root cause

The failure occurred at harness `Init()` (`harness.go:919`), before any EVE device, SDN, or image was provisioned — `evetest status` confirms "No EVE devices found" and `collect-info` confirms no device was ever onboarded. The error is a pure network-level `dial tcp 10.208.13.88:50221: i/o timeout` trying to reach the evetest-broker's gRPC port.

Live confirmation: running `evetest broker status` right now (minutes after the original failure) against the same `10.208.13.88:50221` address still times out identically, so this isn't a one-off blip during startup — the broker host is genuinely unreachable from this runner at present. Everything else in the harness came up fine locally (Adam, image/SFTP/TFTP/OCI servers all started normally at 04:08:44), isolating the problem to connectivity toward this specific remote broker.

This is a different broker IP (`10.208.13.88`) than the one seen in the most recent ledger entry for this run's prior `TestUpgradeSuite` disk-exhaustion failures (`10.208.13.244`), and I found no prior ledger entry matching this "failed to connect to the broker" / dial timeout signature — so this does not appear to be the same recurring issue, and looks like a new/distinct broker-host network outage rather than a code regression. No PR diff was provided, so no RELATED verdict applies.

## [2026-12-08 -- 0.0.0-14.5-stable-8fba7abf (run #120)](https://github.com/lf-edge/eve/actions/runs/47983104932)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/120/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x30ea45a69880
to receive something.
```

##### Claude's conclusion

Host is idle (1% CPU, plenty of free memory, no meaningful swap), ruling out resource contention.

**Root cause:** This is the same known, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall documented in the ledger continuously since **2026-11-20 (run #29)**, and seen again on 2026-11-30, 2026-12-03 (run #95), 2026-12-06 (run #110), and just yesterday 2026-12-07 (run #115). Live device logs show the identical mechanism: after config version 3 (Phase 4, migrating mgmt traffic to the gateway app) was applied at 04:33:57.744, nim's new DPC (index 0, eth1 static `10.60.20.5`) immediately hit `"no DNS server available"` / `context deadline exceeded` pings at 04:34:16, fell back to the old DPC (index 1), which also failed because `eth0` reported "link not up" (both management ports down at once), and got stuck declaring "No testable DPC found" at 04:35:10, only retrying every 60s via `testConnectivityToController`. It finally succeeded (`DPC_SUCCESS`, confirmed live via `DevicePortConfigList/global.json` showing `LastSucceeded: 2026-12-08T04:37:13.675`) about 15 seconds after the test's 180s timeout fired at 04:36:58.837 — nim's reconciler converged correctly, just too late for the test's wait budget. Live SSH confirms the device is now fully healthy (eth1 has the correct static IP, route, and `/etc/resolv.conf`). `evetest broker status` shows the host essentially idle, ruling out host contention. This is not a new issue, and no PR diff was supplied for a relatedness judgment.

## [2026-12-07 -- 0.0.0-14.5-stable-8fba7abf (run #115)](https://github.com/lf-edge/eve/actions/runs/47746133178)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/115/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x36ea69a1e620
to receive something.
```

##### Claude's conclusion

Host is at 73% memory assigned to VMs with only 7% CPU used and no swap — not overcommitted enough to explain a multi-minute DPC stall. I have enough evidence for a root cause.

**Root cause:** Live evidence confirms this is the **known, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall** documented in the ledger since **2026-11-20 (run #29)**, recurring on 2026-11-30, 2026-12-03 (run #95), and again just yesterday, 2026-12-06 (run #110). After Phase 5 began restricting controller/DNS access to the gateway app's WAN IP at 04:46:44, device logs show `nim`'s DPC reconciler stuck in `DPC_ASYNC_WAIT`/retry on `eth1` ("DPC verify: no IP/DNS: will retry... All attempts to connect to adam.evetest:443/api/v2/edgedevice/ping failed... send via eth1 with src IP 10.60.20.5: context deadline exceeded"), while `zedagent`'s metrics sender kept trying a stale cached port state (`eth0` with a now-invalid IP `10.60.10.104`, and `eth1` reported as having "no DNS server available" even though live SSH showed `eth1` already had the correct static IP, route, and `/etc/resolv.conf` entry). The live `/run/nim/DeviceNetworkStatus/global.json` shows `eth1` only reached `LastSucceeded: 2026-12-07T04:51:00` — about 75s after the 180s test timeout fired at 04:49:44 — confirming the device converged correctly, just too late. `evetest broker status` shows the host at only 7% CPU with no swap, ruling out host contention. All other tests in this suite run passed, so there's no shared root cause within this run; this is a repeat of a long-standing, unresolved flake, not a new issue.

## [2026-12-06 -- 0.0.0-14.5-stable-8fba7abf (run #110)](https://github.com/lf-edge/eve/actions/runs/47605995345)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/110/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

The device itself converged correctly and on time: by **04:18:06.545** (literally the DPC-verify cycle right after config was confirmed), `zedagent` had already published a `ZInfoDevice` showing eth0/eth1/eth2 with their correct merged DNS sets and no error, and eth3 with exactly the expected `"no DNS server available"` error (confirmed live via `/run/nim/DeviceNetworkStatus/global.json` and `evetest eve info`, which match the test's expectations perfectly, including right now, 9 minutes later).

The problem is a race in the test itself: `device.WatchDeviceInfo()` only delivers *future* `ZInfoDevice` publishes (`evetest/edgedevice.go:2367`, no replay of cached state), and the test doesn't call it until the `config-applied` checkpoint at **04:18:07** — one second after that last relevant publish. After that, nim did its periodic 5-minute re-verify at 04:23:06 (confirmed in logs, `TestConnectivity`/`DeviceNetworkStatus port modify` events), but `zedagent`'s `handleDNSImpl` → `dnsHasRealChange` (`pkg/pillar/cmd/zedagent/zedagent.go:2468-2472`) deliberately ignores timestamp-only (`LastFailed`/`LastSucceeded`) changes, so no new `PublishDeviceInfoToZedCloud` was triggered (confirmed: zero `PublishDeviceInfoToZedCloud` log lines after 04:18:06 for the entire 420s window). With nothing ever arriving on the watch channel, `Eventually(devUpdates, ...).Should(Receive(matcher))` times out with Gomega's "channel must receive something" — not because anything is wrong on the device, but because the correct, stable state was never re-announced after the subscription began.

This is a different failure mode than every prior `TestDNSFunctionality` ledger entry (2026-11-20 through 2026-11-30 and later), which all involved a genuinely stale/incorrect `"no DNS server available"` error persisting on a port that actually had valid DNS, or a DHCP lease that never came up. Here, by contrast, the live state has never been wrong — it's a check-then-watch gap in the test's `WatchDeviceInfo` usage racing against `zedagent`'s intentional de-duplication of cosmetic DeviceNetworkStatus changes. So while `TestDNSFunctionality` hanging in Phase 1 is a known, recurring flaky area, this specific trigger (test subscribes after the last real info push and no "real" change ever republishes it) hasn't been documented before and looks like a distinct, new root cause rather than a repeat.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3400cceae70
to receive something.
```

##### Claude's conclusion

This confirms the exact same stall mechanism nim is currently stuck in a DPC_IPDNS_WAIT → DPC_FAIL loop on eth1, continuously failing with "interface eth1: no DNS server available" nearly 4 minutes after the migration at 04:54:08, while nim is unable to fall back to the old DPC (index 0) either, since eth0 reports "link not up."

Based on all the evidence gathered, I have enough to write the root cause.

###### Root cause

This is the **known, recurring `TestMgmtTrafficRoutedViaApp` DPC-reconciler-stall issue**, documented in `live-ledger.md` continuously since **2026-11-20 (run #29)**, recurring again on **2026-11-30, 2026-12-01, and most recently 2026-12-03 (run #95)**. Live evidence matches the pattern precisely: Phase 4 submitted the new DPC at 04:54:08 migrating eth1 to a static config (`10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`), but `/persist/status/nim/DevicePortConfigList/global.json` still shows this DPC's eth1 status carrying `"LastError":"no DNS server available"` over 4 minutes later, and live SSH confirms `/etc/resolv.conf` has no `nameserver` line while `eth1` remains bound to its old DHCP lease (`10.60.20.127/24 scope dynamic`) rather than the configured static address — nim never actually tore down/recreated the `DHCP-Client/eth1` item to apply the new DNS config. Live logs show nim cycling endlessly through `DPC verify: Received status DPC_IPDNS_WAIT` → `DPC_FAIL` every ~10s with no progress, and unable to fall back to the previous working DPC either, since `eth0` concurrently reports `"link not up for interface eth0"` (both management ports effectively down at once), so no metrics could reach the controller before the 180s budget expired.

This is the same root cause as the earlier `TestDNSFunctionality` entry in this same artifact run only in the sense that both involve nim's DPC/DNS reconciliation lagging behind config — but the investigation there (`live-investigation.md`) concluded that case was actually a benign test-harness race (state was correct, just not re-announced), whereas here the live device state genuinely never converges within the test window, matching the ledger's established recurring failure mode rather than that other investigation's distinct conclusion. This is a known, unresolved issue first logged 2026-11-20 and recurring on multiple nights since.

## [2026-12-05 -- 0.0.0-14.5-stable-8fba7abf (run #105)](https://github.com/lf-edge/eve/actions/runs/47476239740)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/105/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

This is a repeat of `TestDeviceConnectivitySuite/TestDNSFunctionality`'s long-running, known recurring issue (first documented in the ledger on **2026-11-20/21/22**, recurring again **2026-11-24, 2026-11-25, 2026-11-26, and 2026-11-30**): nim's DPC/DNS-status reconciliation on one or more management ports reports a stale `"no DNS server available"` error well after that port actually has working DNS servers configured, which makes the test's Phase-1 `Eventually` predicate ("all four ports have expected DNS servers; eth3 has a DNS error; DPC healthy") never pass within the 420s budget.

Live evidence from this run: `evetest eve info` currently still shows frozen `networkErr` timestamps (~04:21:46–53) with `"no DNS server available"` for eth1 and eth2, but a live read of `/run/nim/DeviceNetworkStatus/global.json` shows those same ports with `LastError:""` and `LastSucceeded` at **04:30:59** — i.e. they actually converged to healthy only ~59 seconds *after* the test's 420s timeout fired at 04:30:00. Manual `nslookup` from the device confirms eth0/eth1/eth2's configured DNS servers (10.35.0.25, 10.35.1.25/10.35.2.25, 10.35.3.25) all correctly resolve `adam.evetest`, while eth3's intentionally-misconfigured `bad-dns3` server (10.35.4.25) correctly returns `REFUSED` — exactly the expected per-port state, just reached a hair too late. `evetest broker status` was not the limiting factor here (this is a reconciler-timing issue, not DPC verify never finishing).

This matches the same root-cause class repeatedly logged in the ledger for this test — nim's DPC/DeviceNetworkStatus reconciliation lagging a DNS/connectivity check just past this test's timeout window — and has been unresolved/recurring since at least 2026-11-20, so this is not a new failure mode. No PR diff was provided for this investigation.

### TestStorageSuite: failure analysis

#### TestVolumes

##### Failure

```

Told to stop trying after 5.769s.
Stop waiting for: volume v-docker is created
Volume reports an error: Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(6da5871a-582a-4a24-a4d6-a9a314ec4090) error: Get(zedagent/DatastoreConfig) unknown key 6da5871a-582a-4a24-a4d6-a9a314ec4090
uuid:"cbd75381-cfc5-472f-8fc1-01c1ce70424d"  displayName:"v-docker"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1796443884  nanos:717100581}}  state:RESOLVING_TAG  volumeErr:{description:"Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(6da5871a-582a-4a24-a4d6-a9a314ec4090) error: Get(zedagent/DatastoreConfig) unknown key 6da5871a-582a-4a24-a4d6-a9a314ec4090"  timestamp:{seconds:1796443887  nanos:83256106}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_CONTENT_TREE  entity_id:"3ac05cdf-8c1e-416d-8414-8da25c89f27c"}  retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

Host is healthy (4% CPU, 64% memory committed, minimal swap) — this isn't host contention, confirming it's the known EVE-side pubsub race rather than environment slowness.

###### Root cause

This is the known, recurring `DatastoreConfig` pubsub-propagation race first documented in the ledger on **2026-11-21** (`v-vmdk`) and seen again earlier on `v-docker` itself (a different UUID pair). Live evidence: at config-apply time, volumemgr's `lookupDatastoreConfig(6da5871a-...)` failed because its pubsub subscription to `zedagent/DatastoreConfig` hadn't yet received the datastore object zedagent had just created in the same initial batch — the error fired once (04:11:27 per the test log) and self-healed almost immediately. Confirmed live: `/run/zedagent/DatastoreConfig/6da5871a-582a-4a24-a4d6-a9a314ec4090.json` is present and fully populated, and `/run/volumemgr/VolumeStatus/cbd75381-...#0.json` shows `State:110` (CREATED_VOLUME), `Error:""`, `Progress:100`, with `CreateTime` 04:11:55.7 — well within a second of when evetest's 5.769s wait expired. `evetest broker status` shows the host essentially idle (4% CPU, 64% memory committed, negligible swap), ruling out host contention. This is a harmless, self-healing EVE-side race; the test harness's `StopIf` on first error sighting is what turns it into a failure, not a code regression — no PR diff was given for this investigation, so no relatedness verdict is produced.

## [2026-12-04 -- 0.0.0-14.5-stable-8fba7abf (run #100)](https://github.com/lf-edge/eve/actions/runs/47263249321)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/100/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (firewall restricted, check 1/2)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x1c41a1f8eee0
to receive something.
```

##### Claude's conclusion

###### Root cause

This is a **different failure mode** from the previously recurring `TestMgmtTrafficRoutedViaApp` issue in the ledger (known since 2026-11-20/run #29, most recently 2026-12-03/run #95): those prior failures all died in Phase 4 (the "mgmt path migrated to the gateway app" wait) due to nim's DPC/DNS reconciler stalling. This run's Phase 4 actually succeeded quickly (checkpoint `mgmt-via-app-active` reached at 04:43:06), and the timeout instead happened in Phase 5, waiting for a metric update after the SDN firewall was restricted to only allow the app's WAN IP through.

Live inspection shows the real cause: zedrouter's `ni-wan` network instance (which carries the gateway app's WAN-side NAT'd traffic) entered `ZNETINST_STATE_ERROR` almost immediately after creation, first with a `TCIngress/keth0` "Exclusivity flag on, cannot modify" error (cosmetic — TCIngress is only used for traffic mirroring/learning, not forwarding), but this later escalated into the Linux bridge device itself breaking: `VLANBridgeConfigurator.Delete` logged `"link eth0 is not a bridge"`, meaning the actual bridge backing `ni-wan` got replaced/corrupted at the kernel level, severing the app's only path to the physical network. Corroborating this, a live `brctl show`/`ip link` check caught the app's LAN-side vif (`nbu2x1`) completely unattached to any bridge (`no master`), and `logread` shows zedrouter's reconciler later tearing down and rebuilding the *entire* NI config (bridge ports, iptables ACLs, metadata-server DNAT rules) for both NIs around 04:50:01 and 04:51:38, finally self-healing by recreating the bridge under a new name (`bn2` instead of `eth0`) — several minutes after the test's 3‑minute wait budget expired.

This looks like a genuine EVE/zedrouter network-instance-reconciler bug (bridge/TCIngress item lifecycle conflicting with the shared-port naming used for app-routed NIs), not environmental: `evetest broker status` shows the host at 5% CPU with ample free memory, ruling out resource contention. It does **not** appear in `live-ledger.md` under any prior date — this is a first-seen variant, sharing only the outward symptom (metrics timeout in this same test) with the known DPC-stall issue, but with a clearly distinct, newly-observed internal cause.

## [2026-12-03 -- 0.0.0-14.5-stable-8fba7abf (run #95)](https://github.com/lf-edge/eve/actions/runs/47031907188)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/95/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x3ea241385570
to receive something.
```

##### Claude's conclusion

Host load is minimal (0% CPU, lots of free memory), so this isn't resource contention — the failure is on EVE's own management-path reconciliation.

**Root cause:** This is the known, recurring `TestMgmtTrafficRoutedViaApp` failure — first documented in the ledger on **2026-11-20 (run #29)** and recurring repeatedly since (e.g. **2026-11-30, run #80**; also noted at line 132 of the ledger for a run in between). Live device logs show the same pattern each time: after config version 3 was fetched at 04:39:46 (migrating the mgmt default route for eth1 to the gateway-app IP `10.60.20.150`), the DPC on eth1 flapped between `DPC_IPDNS_WAIT`/`DPC_ASYNC_WAIT`/`DPC_FAIL_WITH_IPANDDNS`, with `nim` repeatedly failing connectivity checks (`"All attempts to connect to ...adam.evetest:443/api/v2/edgedevice/ping failed: send via eth1 with src IP 10.60.20.5: ...context deadline exceeded"`) well past the test's 180s window (timeout hit at 04:42:46). Immediately after the pause, live logs show `nim`'s DPC reconciler still actively retrying/reconciling routes for eth1 (e.g. "DPC verify: runVerify, reason: IP address change for interface eth1" at 04:43:29), matching the documented self-healing behavior from prior nights where the DPC eventually converges a few minutes late, just past the test's wait budget. `evetest broker status` shows the host essentially idle (0% CPU, 85GiB free memory), ruling out host contention as a cause. No PR diff was provided for this investigation.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestAccessVLANs

##### Failure

```

Told to stop trying after 34.254s.
Stop waiting for: NI is ONLINE
Network instance is in error state
networkID:"039b1bbd-7dfe-4df7-a839-3c5d6d717729" networkVersion:"1" instType:1 displayname:"vlan-switch" bridgeNum:1 networkErr:{description:"failed to update selection of ports for network instance 039b1bbd-7dfe-4df7-a839-3c5d6d717729: no port is matching label 'switch-ports'" timestamp:{seconds:1796272997 nanos:318034847} severity:SEVERITY_ERROR} state:ZNETINST_STATE_ERROR mtu:1500
```

##### Claude's conclusion

###### Root cause

Live device logs show a classic NI-activation-vs-DPC-convergence race, not a real configuration problem: the `zedagent` DevicePortConfig (which assigns the `switch-ports` shared label to `ethernet1/2/3`) passed its network test at `04:43:10.335`, but at `04:43:17.316-04:43:17.317` zedrouter processed a `DeviceNetworkStatus modify`/`handleDNSImpl` update and, during that transient recompute, logged `failed to update selection of ports for network instance 039b1bbd-...: no port is matching label 'switch-ports'`, flipping the `vlan-switch` NI to `ERROR` — exactly the error the test harness caught. The NI self-healed 29 seconds later at `04:43:46.512` (`ERROR -> ONLINE`), well after the test's 34.254s `StopIf` budget had already expired at `04:43:30`. `evetest broker status` shows the host `farfalle` is healthy (2% CPU, load 2.16, 48% RAM committed, no swapping), ruling out host overcommit as a factor here — this looks like a software-side convergence gap rather than environment slowness.

This is not a repeat of a logged ledger entry (`TestAccessVLANs` / `switch-ports` doesn't appear in `live-ledger.md`), but it shares the same root-cause class the ledger already documents as a known, recurring issue since at least 2026-11-22: NI activation racing ahead of device port/DeviceNetworkStatus convergence after a DPC switch (previously seen as `"no port is matching label 'ethernet0'"` in `TestApplicationGateway`, and affecting `TestLocalNIWithMultiplePorts` on 2026-11-22/23). No other test in this run failed, so there's no shared root cause within this run beyond this one occurrence.

## [2026-12-01 -- 0.0.0-14.5-stable-6dd93fea (run #85)](https://github.com/lf-edge/eve/actions/runs/46572552395)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/85/)

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Timed out after 600.001s.
Expected to satisfy: volume is delivered from the container registry
uuid:"a5f7f797-a2e4-4a30-a436-487031eb9b9f" displayName:"container-registry-test" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1796100563 nanos:374891012}} state:CREATING_VOLUME progressPercentage:100
```

##### Claude's conclusion

###### Root cause

This is the same recurring CAS/containerd layer-unpack stall seen in prior nightlies. Live evidence: `gotest.json` shows the volume entered `CREATING_VOLUME` at 04:50:08, so the 600s `Eventually` timeout expired ~04:59:21(current status) — but the device's own logs show `containerd.go:736 PrepareContainerRootDir` only logged "written image config..." at **04:59:52.849**, and `VolumeStatus` for `a5f7f797-...` now shows `State:110` (CREATED_VOLUME) with `CreateTime: 04:59:52.86` — the volume finished roughly **30s after** evetest gave up, for an image that's only ~150MB (`MaxVolSize` 157188096) with a 56MB/5-layer download that itself completed quickly. `evetest broker status` shows the shared host `farfalle` at 127% of host RAM committed to running VMs (13/16 VMs) with 1.9GiB swap in use and load 10.28 on 40 CPUs — a heavily overcommitted host, plausibly slowing the guest's containerd CAS unpack.

This matches the ledger's known, recurring issue first documented on 2026-11-26 (run #59, identical test/mechanism: same `PrepareContainerRootDir` call finishing just seconds-to-minutes past the 600s deadline under host contention), and recurring again on 2026-11-30 (run #80) under even heavier overcommit. It is not a new failure mode — it's the same infrastructure-timing/host-contention issue, not a code regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x13c61b188310
to receive something.
```

##### Claude's conclusion

###### Root cause

This is the same recurring **nim DPC/DNS reconciler stall** documented in the ledger — live evidence confirms it's a textbook instance, and this time it's not even self-healing within the pause window.

**Live evidence:** Phase 4 of the test (log at 05:26:13) submits a new DPC migrating `eth1` from DHCP to a static config (`10.60.20.5/24`, gateway `10.60.20.150` — the gateway app's LAN IP — DNS `10.16.16.25`). The device's `/persist/status/nim/DevicePortConfigList/global.json` shows this DPC's per-port status for eth1 still carrying `"LastError":"interface eth1: no DNS server available"` as of **05:34:11** (8 minutes after being computed, well past the test's 180s budget — confirmed failed at 05:29:14), even though the DPC's own `DNSServers` field correctly lists `10.16.16.25`. Live `ssh` confirms `/etc/resolv.conf` has **no `nameserver` line at all**, and `eth1` is currently still running `dhcpcd: eth1 [ip4]` bound to a **DHCP lease** (`10.60.20.127/24`, `scope dynamic`) rather than the configured static `10.60.20.5`. The device's own pubsub diff logs show nim actively flip-flopping between the migrated DPC (`TimePriority 05:26:13`) and the prior working DPC (`TimePriority 05:25:37`) every retry cycle, neither ever reaching `DPC_SUCCESS` — i.e. the reconciler never actually tears down/recreates the `DHCP-Client/eth1` item to apply the static config and its DNS server.

Controller-side logs (`evetest eve logs`) also abruptly stop at **05:25:55** — right as Phase 4 begins — since the migration breaks the only path logs/metrics could reach the controller through, consistent with the failure.

This is the **known, recurring `TestMgmtTrafficRoutedViaApp` issue**, first seen **2026-11-20 (run #29)** and recurring again on **2026-11-30 (run #80)** per `live-ledger.md` — both prior instances were the same nim DPC-reconciler-stall symptom and both eventually self-healed a few minutes after the test's timeout. Today's occurrence is the same root cause but notably **worse**: at investigation time (~8 minutes in) it is still actively failing/flip-flopping rather than having already self-healed, so this may be a more persistent variant of the same bug. No earlier failure in this suite run shares this cause (this is the first subtest in this instance), and no PR diff was provided for a relatedness check.

## [2026-11-30 -- 0.0.0-14.5-stable-7864d18e (run #80)](https://github.com/lf-edge/eve/actions/runs/46350461119)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/80/)

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"9dd727ed-201b-46f4-a9a4-64a172b3cfd2" appVersion:"1" AppName:"bad-image-app" state:LOADING volumeRefs:"62000919-90e2-476a-989f-331b84747e3a"
```

##### Claude's conclusion

###### Root cause

The app was never actually stuck — it was still mid-purge, progressing correctly through the exact code path that commit a1582bb40 fixed. Live device state confirms:

- `AppInstanceStatus`/`VolumeStatus`/`VolumeRefStatus` for `9dd727ed...`/`62000919...` all show `PurgeInprogress: BringDown`→`RecreateVolumes` transitioning correctly (per `updatestatus.go:220-237`, the fixed code path), `VerifyOnly` correctly getting cleared, and the new content tree (`0c5ec369...`, `library/nginx:stable`) downloading and then reaching `LOADED` at **04:57:29** — nearly 6 minutes after the purge started at 04:51:10, well past the test's 5-minute (`300s`) `Eventually` timeout.
- Device logs show the download itself finished quickly (all blobs `LOADED`/100% by ~04:51:16), but the volume then sat in `CREATING_VOLUME` while `zedbox`'s containerd CAS layer (`IngestBlob`) unpack processed each of the 9 layers sequentially — one `IngestBlob` completing at 04:56:17 with others still "Attempting to load" at that point, i.e. still unpacking 5+ minutes in.
- The broker host (`farfalle`) is heavily overcommitted (15/18 VMs running, 80 GiB assigned = 127% of host RAM, 5.8/8 GiB swap in use), which plausibly slows containerd's CAS unpack inside the guest, even though the guest itself isn't swapping (658 MiB/7.8 GiB used, no swap).

This matches a previously-seen pattern in the ledger: the 2026-11-26 `TestDatastoreSuite/TestContainerRegistry` failure, where the same containerd/CAS layer-unpack step took ~10.5 minutes and exceeded that test's (longer, 600s) timeout — same underlying slow-unpack mechanism, different test/timeout. `TestPurgeNeverActivatedApp` itself is new (not previously in the ledger) and uses a tighter 5-minute timeout, making it more exposed to this same class of slowness. This does not look like a bug in the purge fix itself — the fix logic executed correctly; it's an infrastructure-timing issue.

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Timed out after 600.001s.
Expected to satisfy: volume is delivered from the container registry
uuid:"778596c9-0baf-423e-882b-c38a189f4d39" displayName:"container-registry-test" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1796017089 nanos:177349837}} state:CREATING_VOLUME progressPercentage:100
```

##### Claude's conclusion

###### Root cause

This is the same failure as a prior nightly (ledger entry for 2026-11-26, run #59): a normally-fast containerd/CAS unpack of a tiny container image runs long enough to blow past the test's 600s `Eventually` timeout. Live evidence from this run:

- `gotest.json` shows the test applied the app config at **05:38:09** (`lastRefcountChangeTime` 1796017089 = 05:38:09), with the registry-side image pull already done by 05:38:04 (56MB/5 layers in ~4s — the download path is fine).
- The 600s timeout therefore expired at **05:48:09**, but on the device the volume's `CreateVolume`/`PrepareContainerRootDir` (`pkg/pillar/cas/containerd.go:736`, "written image config...") only completed at **05:48:16.9**, and `volumemgr` marked it `CREATED_VOLUME` at **05:48:17.2** — roughly 8 seconds after evetest gave up, for an image whose `MaxVolSize` is only ~150MB.
- Device log-rotation intervals on this VM grew from ~15-20s early in the run to 100-119s near the end (`dev.log.*.gz` timestamps), consistent with the VM itself being CPU-starved during the unpack rather than the unpack doing genuinely heavy work.
- `evetest broker status` currently shows the shared host (`farfalle`) at load 8.35 on 40 CPUs, 86% of host RAM committed to VMs, and 3.6 GiB of swap in use — essentially the same contention profile (89% RAM, load ~8-9.5, 2.6 GiB swap) recorded for the prior 2026-11-26 occurrence of this exact test/uuid-pattern failure.

This is a known, recurring issue, first seen in the ledger on 2026-11-26 (run #59) with an identical signature (same test, same ~10-minute CAS unpack finishing just after the 600s deadline, same broker-contention correlation) — not a new regression. No PR diff was given for this investigation, so no RELATED line.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64" cpuArch:"x86_64" platform:"x86_64" ncpu:4 memory:7814 storage:63153 powerCycleCounter:-1 minfo:{manufacturer:"QEMU" productName:"Standard PC (Q35 + ICH9, 2009)" version:"pc-q35-11.0" serialNumber:"FDLDSBQT" UUID:"Not Settable" biosVendor:"EDK II" biosVersion:"unknown" biosReleaseDate:"02/02/2022"} network:{macAddr:"da:39:78:d0:19:f2" devName:"ethernet0" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796017763 nanos:781378423}} localName:"eth0" proxy:{}} network:{macAddr:"1e:68:56:62:e1:30" devName:"ethernet1" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{timestamp:{seconds:1796017823 nanos:847359793}} localName:"eth1" proxy:{}} network:{macAddr:"ce:30:0f:9c:43:d9" devName:"ethernet2" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1796017823 nanos:843271737} severity:SEVERITY_ERROR} localName:"eth2" proxy:{}} network:{macAddr:"d6:42:ef:26:d8:c8" devName:"ethernet3" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} ipv4_up:true uplink:true networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving" timestamp:{seconds:1796017823 nanos:842854429} severity:SEVERITY_ERROR} localName:"eth3" proxy:{}} assignableAdapters:{type:PhyIoNetEth name:"ethernet0" members:"ethernet0" usedByBaseOS:true ioAddressList:{macAddress:"da:39:78:d0:19:f2"} usage:PhyIoUsageMgmtOnly} assignableAdapters:{type:PhyIoNetEth name:"ethernet1" members:"ethernet1" usedByBaseOS:true ioAddressList:{macAddress:"1e:68:56:62:e1:30"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet2" members:"ethernet2" usedByBaseOS:true ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"} usage:PhyIoUsageMgmtAndApps} assignableAdapters:{type:PhyIoNetEth name:"ethernet3" members:"ethernet3" usedByBaseOS:true ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"} usage:PhyIoUsageMgmtOnly} dns:{DNSservers:"10.35.4.25:53" DNSservers:"10.35.0.25:53" DNSservers:"10.35.1.25:53"} storageList:{device:"nbd10"} storageList:{mountPath:"/config" total:1} storageList:{device:"vda2" total:512 partitionLabel:"IMGA" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"} storageList:{mountPath:"/hostfs" total:265} storageList:{mountPath:"/persist/patchEnvelopesUsageCache"} storageList:{device:"nbd3"} storageList:{mountPath:"/persist/tmp"} storageList:{mountPath:"/persist/memory-monitor/output"} storageList:{device:"nbd13"} storageList:{device:"vda4" total:1 partitionLabel:"CONFIG" partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"} storageList:{device:"nbd9"} storageList:{mountPath:"/" total:3907} storageList:{device:"vda3" total:512 partitionLabel:"IMGB" partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"} storageList:{mountPath:"/persist/checkpoint"} storageList:{device:"nbd7"} storageList:{mountPath:"/persist/vault/downloader"} storageList:{mountPath:"/persist/certs"} storageList:{mountPath:"/persist/vault/containerd"} storageList:{mountPath:"/persist/status"} storageList:{mountPath:"/persist/patchEnvelopesCache"} storageList:{device:"vda1" total:36 partitionLabel:"EFI System" partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"} storageList:{mountPath:"/persist" total:63153 storageLocation:true} storageList:{device:"nbd11"} storageList:{device:"nbd15"} storageList:{mountPath:"/persist/pubsub-large"} storageList:{device:"nbd14"} storageList:{device:"nbd0"} storageList:{device:"nbd2"} storageList:{mountPath:"/persist/clear"} storageList:{device:"nbd8"} storageList:{mountPath:"/persist/clear/volumes"} storageList:{mountPath:"/persist/vault/verifier"} storageList:{mountPath:"/persist/agentdebug"} storageList:{mountPath:"/persist/vault/volumes"} storageList:{mountPath:"/persist/vault"} storageList:{device:"nbd6"} storageList:{mountPath:"/persist/containerd-system-root"} storageList:{device:"nbd12"} storageList:{mountPath:"/persist/ingested"} storageList:{mountPath:"/persist/netdump"} storageList:{device:"nbd1"} storageList:{device:"vda9" total:64473 partitionLabel:"P3" partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c" partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"} storageList:{mountPath:"/persist/newlog"} storageList:{mountPath:"/persist/log"} storageList:{device:"nbd5"} storageList:{device:"nbd4"} storageList:{device:"vda" total:65536} bootTime:{seconds:1796017393} swList:{activated:true partitionLabel:"IMGA" partitionDevice:"/dev/vda2" partitionState:"active" status:INSTALLED shortVersion:"0.0.0-14.5-stable-7864d18e-kvm-amd64" downloadProgress:100 userStatus:UPDATED} swList:{partitionLabel:"IMGB" partitionDevice:"/dev/vda3" partitionState:"unused" status:INITIAL} HostName:"f4ebfbd0-6c6d-46db-9ba0-fd199f686db6" lastRebootReason:"NORMAL: First boot of device - at 2026-11-30T05:43:49.224916354Z" lastRebootTime:{seconds:1796017429 nanos:224916354} systemAdapter:{status:{version:1 key:"zedagent" timePriority:{seconds:1796017507 nanos:738135006} lastSucceeded:{seconds:1796017823 nanos:847436118} ports:{ifname:"eth0" name:"ethernet0" isMgmt:true dhcpType:4 subnet:"172.30.0.0/24" domainname:"test." proxy:{} macAddr:"da:39:78:d0:19:f2" IPAddrs:"172.30.0.123" defaultRouters:"172.30.0.1" dns:{DNSservers:"10.35.5.25" DNSservers:"10.35.0.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796017763 nanos:781378423}} usage:PhyIoUsageMgmtOnly networkUUID:"97c0a17a-e4a4-461a-85b1-eb9bbd0c6906" cost:2 mtu:1500} ports:{ifname:"eth1" name:"ethernet1" isMgmt:true dhcpType:4 subnet:"172.30.1.0/24" domainname:"test." proxy:{} macAddr:"1e:68:56:62:e1:30" IPAddrs:"172.30.1.42" defaultRouters:"172.30.1.1" dns:{DNSservers:"10.35.6.25" DNSservers:"10.35.1.25" DNSservers:"10.35.2.25" DNSdomain:"test."} up:true err:{timestamp:{seconds:1796017823 nanos:847359793}} usage:PhyIoUsageMgmtAndApps networkUUID:"3d5a239e-e68c-4fb6-84d2-71156f3bd40a" cost:2 mtu:1500} ports:{ifname:"eth2" name:"ethernet2" isMgmt:true dhcpType:4 subnet:"172.30.2.0/24" domainname:"test." proxy:{} macAddr:"ce:30:0f:9c:43:d9" IPAddrs:"172.30.2.146" defaultRouters:"172.30.2.1" dns:{DNSservers:"10.35.7.25" DNSservers:"10.35.3.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available" timestamp:{seconds:1796017823 nanos:843271737} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtAndApps networkUUID:"192f8141-bb14-4f00-90d9-2dc61a124852" cost:1 mtu:1500} ports:{ifname:"eth3" name:"ethernet3" isMgmt:true free:true dhcpType:4 subnet:"172.30.3.0/24" domainname:"test." proxy:{} macAddr:"d6:42:ef:26:d8:c8" IPAddrs:"172.30.3.10" defaultRouters:"172.30.3.1" dns:{DNSservers:"10.35.4.25" DNSdomain:"test."} up:true err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving" timestamp:{seconds:1796017823 nanos:842854429} severity:SEVERITY_ERROR} usage:PhyIoUsageMgmtOnly networkUUID:"acf11bf4-ee95-472b-a259-325bdbcb37fb" mtu:1500}}} HSMStatus:NOTFOUND HSMInfo:"Not Available" dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED info:"TPM is either absent or not in use" vaultList:{name:"Application Data Store" status:DATASEC_AT_REST_DISABLED vaultErr:{description:"TPM is either absent or not in use" timestamp:{seconds:1796017496 nanos:991497632} severity:SEVERITY_ERROR} pcrStatus:PCR_DISABLED unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}} sec_info:{sha_root_ca:"4;\x8a\xb4\x82\xf7{ܘ\xb7D)\x82ru+\xa4\x93\xf8A\x83\xdd\xea\xed00\x8d\xefi\x07\xba\xa2"} configItemStatus:{configItems:{key:"agent.nim.debug.loglevel" value:{value:"debug"}} configItems:{key:"agent.nim.debug.remote.loglevel" value:{value:"debug"}} configItems:{key:"app.allow.vnc" value:{value:"true"}} configItems:{key:"debug.default.loglevel" value:{value:"debug"}} configItems:{key:"debug.default.remote.loglevel" value:{value:"debug"}} configItems:{key:"debug.enable.console" value:{value:"true"}} configItems:{key:"debug.enable.ssh" value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}} configItems:{key:"newlog.allow.fastupload" value:{value:"true"}} configItems:{key:"timer.config.interval" value:{value:"5"}} configItems:{key:"timer.download.retry" value:{value:"60"}} configItems:{key:"timer.location.app.interval" value:{value:"20"}} configItems:{key:"timer.location.cloud.interval" value:{value:"300"}} configItems:{key:"timer.metric.interval" value:{value:"20"}} configItems:{key:"timer.port.testduration" value:{value:"10"}} configItems:{key:"timer.port.testinterval" value:{value:"60"}} configItems:{key:"timer.test.baseimage.update" value:{value:"60"}}} last_boot_reason:BOOT_REASON_FIRST hardware_watchdog_present:true capabilities:{HWAssistedVirtualization:true IOVirtualization:true} state:ZDEVICE_STATE_ONLINE storage_info:{pool_name:"/persist" storage_type:STORAGE_TYPE_INFO_EXT4 storage_state:STORAGE_STATUS_ONLINE disks:{disk_name:{name:"/dev/vda9" serial:"unknown"} status:STORAGE_STATUS_ONLINE smart_status:"failed"}} attestation_info:{state:ATTESTATION_STATE_COMPLETE error:{description:"[ATTEST] No escrow data" timestamp:{seconds:1796017506 nanos:950169131} severity:SEVERITY_ERROR}} api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG optional_capabilities:{}
```

##### Claude's conclusion

Unrelated to resolv.conf/DNS generation — no PR diff was given for this task anyway, so no relatedness verdict is needed. Here's my analysis.

**Root cause:** `eth2` is stuck reporting `interface eth2: no DNS server available` even though its `DeviceNetworkStatus` correctly lists valid DNS servers (`10.35.7.25`, `10.35.3.25`) — confirmed live via `nslookup adam.evetest` against both servers, which resolve successfully. The actual bug is in `/etc/resolv.conf` generation: nim writes 5 `nameserver` lines (one per port's DNS servers, in port-iteration order: eth3, eth0, eth1, eth2, eth1), but Go's resolver (used by `ResolverWithLocalIP` in `pkg/pillar/controllerconn/resolver.go`) only reads the first 3 nameserver lines from `resolv.conf` — a documented, hardcoded Go stdlib limitation called out in that file's own top-of-file comment. eth2's only DNS entry lands on line 4, past that cutoff, so the Go resolver never dials it; the 3 servers it does try all get filtered by `skipNs` as belonging to other interfaces' subnets, so `dnsWasAvail` is never set and `DNSNotAvailError` fires deterministically on every connectivity check for eth2.

This exact symptom (eth2 reporting a spurious "no DNS server available" error despite valid `DNSServers`) is a **known, recurring issue** in the ledger — it previously caused `TestDNSFunctionality` failures on 2026-11-24 and 2026-11-25 (run #49, #54), characterized then as a "stale/raced error." Today's investigation refines that: it isn't a race, it's deterministic — with 4 management ports each contributing DNS servers in this test topology, the combined list reliably exceeds Go's 3-nameserver read limit, and eth2 (not first in iteration order) is the one left out. This is unrelated to the recent SR-IOV interface-ordering commits in this branch's history (`d367381f4`, `7864d18e6`), which touch VF/PCI ordering, not DNS/resolv.conf handling.
#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.001s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x26daa4f77260
to receive something.
```

##### Claude's conclusion

Host looks healthy (5% CPU, plenty of memory/swap free, only 3 light sessions) — this isn't an environmental/overload issue. That confirms the delay is a genuine EVE-side reconciler behavior, not host contention.

**Root cause:** This is the same `TestMgmtTrafficRoutedViaApp` failure mode documented in the ledger since **2026-11-20 (run #29)** — a nim DPC-reconciler stall when migrating the mgmt port (eth1) from DHCP to a static config with the app's gateway as default route. Live evidence from this device's `logread`: the new static DPC for eth1 (`10.60.20.5/24`, gateway `10.60.20.150`, DNS `10.16.16.25`) was computed at **06:19:52**, but eth1 kept reporting `interface eth1: no DNS server available` continuously while nim retried `DPC verify` with escalating backoff (1.8s → 3.8s → 14s → 24s…) — the `DHCP-Client/eth1` reconciler item (the thing that actually invokes `dhcpcd` with `--static domain_name_servers=10.16.16.25` and regenerates `/etc/resolv.conf`) was never deleted/recreated during that whole window. It was only torn down and rebuilt after a `DPC verify: Restarting verification, reason: testConnectivityToController` event fired at **06:23:06** (after nim exhausted the DPC list and fell back to "All management ports are marked failed; trying all"), and the DPC finally reached `DPC_SUCCESS` at **06:23:18** — about 3 minutes 26 seconds after being computed, well past the test's 180s wait budget. Current state (post-pause) confirms full self-healing: `/etc/resolv.conf` has `nameserver 10.16.16.25`, routes are correct, and the DPC shows `LastSucceeded` with no error. `evetest broker status` shows the host at 5% CPU with ample free memory/swap, ruling out host contention as a contributing factor.

This shares a root cause with the earlier `TestDNSFunctionality` failure in this same suite run (also a transient "no DNS server available" error on a port whose `DeviceNetworkStatus` already listed valid DNS servers, which self-healed shortly after that test's own timeout) — both point to the same underlying class of bug: nim's DPC/DNS reconciliation lagging well behind the `DeviceNetworkStatus` it publishes. This specific test/symptom is a **known, recurring issue** per the ledger, first seen on 2026-11-20 (run #29) with nearly identical timing (DPC applied, DNS unavailable for ~3.5 minutes, self-heals just after the test's own pause) — the issue has now recurred at least once more ten days later, so it is still unresolved as of today's run.

### TestDiagSuite: failure analysis

#### TestDiagOutput

##### Failure

```
timed out after 30m0.000174409s (excluding download) waiting for app "4fdfa6f5-c5d8-40a5-b98b-4d3d9a7c93ed" (diag-reader) on device "edge-dev" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

zedbox is alive and simply blocked in a futex wait (normal goroutine scheduling), not crashed/deadlocked — consistent with it actively working through a slow I/O-bound task.

###### Root cause

The app's volume (`d47295f5…#0`, a container rootfs) entered `CREATING_VOLUME` at 04:30:17 and `volumemgr` logged the `CreateVolume`/CAS layer-unpack call at 04:30:18.812 — but it still hadn't finished when evetest's 30-minute wait expired at ~04:52:30, and as of my live check (04:56, over 26 minutes after it started) the unpack was **still actively running**: `/persist/vault/volumes/.../image-config.json` was written at 04:54 and `rootfs/` was still being populated at 04:55. Inside the device, `top` shows 32.4% iowait with load 7.1 on a 4-CPU VM — i.e. this is a genuine (if extreme) slow I/O stall in the containerd/CAS unpack step, not a deadlock (zedbox is alive, blocked on a normal futex wait). `evetest broker status` shows the shared Proxmox host `farfalle` at 127% of host RAM committed to running VMs with 4.5 GiB of 8 GiB swap in use — a more overcommitted state than previously observed, which corroborates the I/O slowness, though it only reflects current host load, not load at failure time.

This matches a known, recurring pattern in the ledger: the 2026-11-26 entry (`TestDatastoreSuite/TestContainerRegistry`) diagnosed the identical mechanism — containerd CAS layer-unpack taking far longer than expected (~10.5 min vs. a 600s timeout) under host overcommit (89% RAM, swap in use at the time). Today's host is even more overcommitted (127% vs 89%), and the stall is correspondingly worse (>26 min and still ongoing vs. ~10.5 min). However, `TestDiagSuite`/`TestDiagOutput` itself has not appeared in the ledger before, so while the failure mode is a recurring/known class of issue (CAS unpack stalls under host resource contention), this exact test hitting it is new.

### TestStorageSuite: failure analysis

#### TestVolumes

##### Failure

```

Told to stop trying after 11.296s.
Stop waiting for: volume v-docker is created
Volume reports an error: Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(271df9cb-98f5-48f0-87eb-8cc36d06adec) error: Get(zedagent/DatastoreConfig) unknown key 271df9cb-98f5-48f0-87eb-8cc36d06adec
uuid:"947a6cf4-a243-4a45-b8a6-0e899c6d3275"  displayName:"v-docker"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1796019442  nanos:933786921}}  state:RESOLVING_TAG  volumeErr:{description:"Found error in content tree v-docker-image attached to volume v-docker: lookupDatastoreConfig(271df9cb-98f5-48f0-87eb-8cc36d06adec) error: Get(zedagent/DatastoreConfig) unknown key 271df9cb-98f5-48f0-87eb-8cc36d06adec"  timestamp:{seconds:1796019445  nanos:877602440}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_CONTENT_TREE  entity_id:"a4dd2e73-0c6a-4b3c-965b-2aa2f1d43cac"}  retry_condition:"Will retry when datastore available"}
```

##### Claude's conclusion

###### Root cause

This is the same self-healing `DatastoreConfig` pubsub race documented in the ledger for 2026-11-21 (`TestStorageSuite/TestVolumes`, then on `v-vmdk`), now recurring on `v-docker`. Live device logs show at 06:17:22.905 `volumemgr`'s `populateDatastoreFields(a4dd2e73-...)` hit `lookupDatastoreConfig(271df9cb-...) error: ... unknown key` — the downloader/volumemgr's pubsub subscription to `zedagent/DatastoreConfig` momentarily hadn't yet received the datastore object that zedagent had just created in the same initial config-apply batch. The error logged exactly once and never recurred; live inspection confirms full recovery: `/run/zedagent/DatastoreConfig/271df9cb-....json` is present and populated, `ContentTreeStatus` for `a4dd2e73-...` shows `State:103` (LOADED) with `Error:""` and `AllDatastoresResolved:true`, and `VolumeStatus` for `947a6cf4-...` shows `State:107` with `Error:""` and `Progress:100`.

This is a known/recurring issue in the ledger, first seen 2026-11-21 (same mechanism, different volume: `v-vmdk`/datastore `479a4390-...` there vs. `v-docker`/datastore `271df9cb-...` here). As before, the underlying EVE behavior is a harmless transient pubsub-propagation race that self-heals within seconds; the test failure stems from the evetest harness's `StopIf(volumeHasError)` treating the first error sighting as fatal rather than tolerating the subsequent successful state.

## [2026-11-26 -- 0.0.0-14.5-stable-04b81506 (run #59)](https://github.com/lf-edge/eve/actions/runs/45752390105)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/59/)

### TestDatastoreSuite: failure analysis

#### TestContainerRegistry

##### Failure

```

Timed out after 600.001s.
Expected to satisfy: volume is delivered from the container registry
uuid:"064f84a0-50c0-43ff-9f65-f8ae73b7e69a"  displayName:"container-registry-test"  usage:{createTime:{seconds:-62135596800}  refCount:1  lastRefcountChangeTime:{seconds:1795668066  nanos:278161779}}  state:CREATING_VOLUME  progressPercentage:100
```

##### Claude's conclusion

###### Root cause

The volume did not get stuck — it was simply extremely slow. The test's `datastore_test.go:827` check waits up to 600s for the container volume to reach `CREATED_VOLUME`; the live device logs show `CreateVolume`/`PrepareContainerRootDir` (CAS layer-unpack, `pkg/pillar/cas/containerd.go:736`) was invoked at **04:41:55.632** and didn't log completion ("written image config...") until **04:52:29.412** — a ~10.5 minute unpack of a volume that `updateVolumeSizes` later reports as only ~150 MB (`MaxVolSize` 157184000). The volume actually reached `CREATED_VOLUME` at 04:52:30, about 84s after evetest had already given up at the 600s timeout (04:51:06). All the earlier steps (download/verify of the 5 image layers from the embedded OCI registry) completed normally and quickly by 04:41:54, so the registry/download path is not implicated — the hang is isolated to the containerd/CAS unpack step itself.

`evetest broker status` shows the shared Proxmox host (`farfalle`) currently running 12/16 VMs with 89% of host RAM committed to VMs and 2.6 GiB of swap in use, plus a load average of ~8–9.5 on top. That's consistent with a resource-starved host causing an otherwise-fast (normally seconds) layer-extraction to take over 10 minutes — though since this reflects the host's state now rather than at 04:41–04:52, it's corroborating rather than conclusive.

This is not a repeat of the `TestStorageSuite/TestVolumes` pubsub-race failure seen in the ledger (2026-11-21) — that was a different root cause (a transient, self-healing `DatastoreConfig` pubsub race). I found no prior occurrence of `TestDatastoreSuite/TestContainerRegistry` in the ledger, so this appears to be a new/first-seen failure, likely an environment/host-contention issue rather than a code regression.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7814  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-10.1"  serialNumber:"TRZGIS5U"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795667484  nanos:237658103}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  dns:{DNSservers:"10.35.6.25"}  ipv4_up:true  uplink:true  networkErr:{description:"interface eth1: no suitable IP address available"  timestamp:{seconds:1795667484  nanos:237626183}  severity:SEVERITY_ERROR}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795667484  nanos:237541873}}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.3.25:53: skipped nameserver 10.35.3.25: DNS server is from a different network"  timestamp:{seconds:1795667484  nanos:230367986}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.0.25:53"  DNSservers:"10.35.3.25:53"  DNSservers:"10.35.4.25:53"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd13"}  storageList:{device:"nbd8"}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd1"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/status"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/"  total:3907}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/clear"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd5"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/hostfs"  total:265}  storageList:{mountPath:"/persist/netdump"}  storageList:{device:"nbd9"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd12"}  storageList:{device:"nbd2"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd15"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd0"}  storageList:{device:"nbd11"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"nbd3"}  storageList:{mountPath:"/persist/containerd-system-root"}  bootTime:{seconds:1795667073}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-14.5-stable-04b81506-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"aa69e0aa-a4c5-49ff-a536-be1bc1d18fa8"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-26T04:25:29.563517038Z"  lastRebootTime:{seconds:1795667129  nanos:563517038}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795667231  nanos:260088841}  lastSucceeded:{seconds:1795667484  nanos:238045758}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795667484  nanos:237658103}}  usage:PhyIoUsageMgmtOnly  networkUUID:"62cac3a5-1d45-4572-9401-7a050d47dc34"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  proxy:{}  macAddr:"1e:68:56:62:e1:30"  dns:{DNSservers:"10.35.6.25"}  up:true  err:{description:"interface eth1: no suitable IP address available"  timestamp:{seconds:1795667484  nanos:237626183}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"061be556-51f2-44c4-9fa2-385caa78aa92"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795667484  nanos:237541873}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"01e94d16-60f4-47e9-ae78-0956e9763319"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.3.25:53: skipped nameserver 10.35.3.25: DNS server is from a different network"  timestamp:{seconds:1795667484  nanos:230367986}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"3082a815-776f-4a71-bdda-fbb03c5773e2"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795667210  nanos:811324882}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"LE\xf9?\xb7\xadC\xb9M\xec\xda|\xda\x19\xb4j\x18\x9e/`\xe11t\xa9\xec{<\xa82es\xab"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

`TestDNSFunctionality`'s `Eventually` predicate requires all four ports to have expected DNS servers, eth3 to show a DNS error, and the DPC to be healthy — but **eth1 never acquired an IP address at all** for the entire 420s window (and still hasn't, live). Nim's DPC reconciler log shows it started `dhcpcd` on eth1 at `04:27:48`, the command failed with `exit status 1` ~17s later at `04:28:05` (no lease obtained), and the reconciler then marked the DHCP-client-create as "finalized" without retrying — leaving no `dhcpcd` process at all for eth1 (confirmed live: only eth0/eth2/eth3 have `dhcpcd` processes running). Consequently `DeviceNetworkStatus`/`DevicePortConfig` for eth1 has stuck on `LastError: "interface eth1: no suitable IP address available"` since boot, which permanently fails the "all four ports have expected DNS servers"/"DPC healthy" conditions (eth3's DNS-resolution error, by contrast, is present and expected). SDN-side config for network1/bridge1 (DHCP server, bridge, veth) looks correctly set up, so this looks like a lease that was never obtained/retried on the EVE/nim side rather than an SDN misconfiguration.

This is the same test as a prior ledger entry (2026-11-25, run #54, and recurring since at least 2026-11-22) that also failed on `TestDNSFunctionality` with a stuck `Eventually` loop due to a bad port error, but the earlier entries' root causes were different: a stale "no DNS server available" race on eth2 (2026-11-24/25) and a DPC-reconciler delay applying a DHCP→static change on eth1 (migration test). Today's failure — eth1 never getting a DHCP lease at all, with `dhcpcd` exiting and never being retried — hasn't appeared in the ledger before, so while `TestDNSFunctionality` has a recurring history of DPC/DNS-convergence races, this specific no-IP-on-eth1 failure mode looks new. The broker host is moderately loaded (89% of RAM committed to VMs, load 6.3/40 CPUs, some swap in use) but not clearly overloaded, so it's a plausible but unconfirmed contributing factor to the DHCP timeout rather than a clear cause.

## [2026-11-25 -- 0.0.0-14.5-stable-bfde35f1 (run #54)](https://github.com/lf-edge/eve/actions/runs/45543750155)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/54/)

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7814  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"TRUH3BK6"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795580730  nanos:186903186}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795580670  nanos:145585312}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1795580730  nanos:182319973}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving"  timestamp:{seconds:1795580730  nanos:181867621}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{device:"nbd14"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/log"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{device:"vda"  total:65536}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{device:"nbd1"}  storageList:{device:"nbd3"}  storageList:{device:"nbd10"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/memory-monitor/output"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/vault"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{mountPath:"/persist/certs"}  storageList:{device:"nbd7"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{mountPath:"/"  total:3907}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/config"  total:1}  storageList:{device:"nbd13"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/newlog"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/tmp"}  storageList:{mountPath:"/hostfs"  total:265}  storageList:{device:"nbd5"}  storageList:{device:"nbd9"}  storageList:{device:"nbd2"}  bootTime:{seconds:1795580309}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-14.5-stable-bfde35f1-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"661cdd58-3392-43e9-926a-819dbf936fc7"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-25T04:18:55.450705057Z"  lastRebootTime:{seconds:1795580335  nanos:450705057}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795580413  nanos:581231049}  lastSucceeded:{seconds:1795580730  nanos:186972760}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795580730  nanos:186903186}}  usage:PhyIoUsageMgmtOnly  networkUUID:"127d2eaf-3af5-4413-9e8a-a71d0efc2fae"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795580670  nanos:145585312}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"21935f1b-1897-4e4c-9eb5-cb68a1b132f5"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1795580730  nanos:182319973}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"443907b1-73b2-448f-b5e1-0ddea9ae0842"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.4.25:53: server misbehaving"  timestamp:{seconds:1795580730  nanos:181867621}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"baed256d-453b-4cb5-98c4-0653eca0dac9"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795580403  nanos:112884503}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"(\xcc>\xe5\n\x08\n9\xfa\xd0\x10\x8d\xa1\x94=\xf6I\xa8R\x10\xc06cA\xd8\xed\xff}\"lH\x7f"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE}  api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

`TestDNSFunctionality` is stuck in its Phase-1 `Eventually` loop because **eth2** keeps reporting `interface eth2: no DNS server available` even though its `DNSServers` field is consistently populated. Live evidence confirms this: `/run/nim/DeviceNetworkStatus/global.json` on the still-paused device shows eth2 with two valid DNS servers (`10.35.7.25`, `10.35.3.25`), and the device-info snapshot's `networkErr` for eth2 carries the "no DNS server available" error at the same timestamp eth0/eth1 report success — a stale/raced error alongside correct current state. The nim logs show this firing on every ~60s DPC-verify cycle (`04:22:30`, `04:23:30`, `04:24:30`, ... `04:27:30`, 40 occurrences total), the same per-cycle pattern as before. The test only tolerates an error on eth3 (deliberately broken), so eth2's spurious error keeps failing the predicate for the full 420s budget.

This is a known, recurring issue: it matches the exact same root cause already documented in the ledger's 2026-11-22 entry (run #39) — eth2 failing `TestConnectivity`/`DNSNotAvailError` despite `DeviceNetworkStatus` showing valid DNS servers for eth2 in the same verify cycle — pointing to a timing race in EVE's DNS-verification path (`dpcmanager`/`netmonitor` sampling a stale resolv.conf view just before the connectivity probe runs). It last appeared on 2026-11-22 and does not appear in the 2026-11-23 or 2026-11-24 ledger entries, so it's intermittent/recurring rather than a brand-new regression from tonight's commits. This is unrelated to tonight's other failure in the same run (`TestLocalNIWithMultiplePorts`'s PortProber slow-convergence timing).

## [2026-11-24 -- 0.0.0-14.5-stable-bfde35f1 (run #49)](https://github.com/lf-edge/eve/actions/runs/45323297285)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/49/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 19.479s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"3a39f4fe-c4dc-4f84-acd1-11db19588f9f"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795503835  nanos:746037945}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

###### Root cause

Live inspection of the paused device shows this is a **startup/convergence race during NI activation**, not a persistent misconfiguration. At the moment of failure, `/run/zedrouter/NetworkInstanceStatus/3a39f4fe-....json` showed the NI's `Ports` list still using raw kernel-assigned interface names (`eth0`/`eth1`/`eth2`/`eth3`), while `PortProber` had only just started probing them (`"PortProber: Started port probing for route dst=0.0.0.0/0 ..."` at `07:03:55.745786`), producing the `"... is not matching any port"` error within the same millisecond — before any probe result could possibly have arrived. The device log confirms the actual fix-up happens ~49s later: at `07:04:44` zedrouter removes the probed ports named `eth0..eth3` and re-adds them as `ethernet0..ethernet3` (the proper logical adapter names), after which `PortProber` immediately resolves both the `internet` and `httpserver` labeled routes to `ethernet0`. So the NI is activated and its static-route labels are evaluated against transient/temporary port names before the device's final logical port naming has been applied, and the test's `niHasError` `StopIf` treats this transient `ZNETINST_STATE_ERROR` as fatal rather than waiting it out (consistent with 19.5s elapsed vs. the test's `StopIf`/early-bail behavior).

`TestPropagatedRoutes`, which ran immediately before in this suite, passed cleanly, so there's no shared cause with another failure in this run.

This is a known, recurring issue per the ledger: the identical failure signature (same `eth0/eth1/eth2/eth3` naming, same `networkErr` text for `internet`/`httpserver` labels "is not matching any port", same `niHasError` quick-bail) appeared in the **2026-11-22** entry (2.116s failure), which was diagnosed there as a startup convergence race with transient bogus routes. A second, differently-shaped manifestation of the same test (slow TCP-probe convergence past the 10-minute budget) also recurred on 2026-11-23. So `TestLocalNIWithMultiplePorts` in `TestAppRoutingSuite` has been intermittently failing on NI-activation convergence races since at least 2026-11-22, and tonight's failure adds concrete evidence (the `eth0→ethernet0` rename event) pinpointing one specific cause of that race: route-label resolution running against pre-rename port names.
#### TestApplicationGateway

##### Failure

```

Told to stop trying after 26.575s.
Stop waiting for: ni-eth0 is ONLINE
Network instance is in error state
networkID:"d8b70e83-e58f-4744-8256-c9e36d5f9269"  networkVersion:"1"  instType:2  displayname:"ni-eth0"  bridgeNum:4  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:04"  ipAddress:"10.50.0.1"}  networkErr:{description:"failed to select ports for network instance d8b70e83-e58f-4744-8256-c9e36d5f9269: no port is matching label 'ethernet0'"  timestamp:{seconds:1795504735  nanos:955882760}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500
```

##### Claude's conclusion

###### Root cause

Live logs show zedrouter failed sanity-checking `ni-eth0` (port label `ethernet0`) at `07:18:55.955` with `"no port is matching label 'ethernet0'"`, right as `nim` was mid-flight switching the device's active DevicePortConfig from the generic "lastresort" DPC (ports named plain `eth0`/`eth1`) to the final controller-supplied "zedagent" DPC (ports relabeled `ethernet0`/`ethernet1`). The nim log at `07:18:54.486-07:18:54.5xx` shows it tearing down the DHCP clients/routes for `eth0`/`eth1` and reconfiguring under the new logical labels in the same window the NI (created at `07:18:54.527`) was being activated — so `DeviceNetworkStatus` momentarily had no port matching the label `ethernet0` when zedrouter went to select ports, exactly the kind of transient convergence gap seen before. `PortProber` only picked up `ethernet0` at `07:19:26.480`, long after the test's 26.6s `StopIf` budget had already given up.

This is the same underlying race already diagnosed for `TestLocalNIWithMultiplePorts` earlier in this very run (`live-investigation.md`): NI activation and route/port-label resolution racing ahead of the device's DPC/logical-port-naming convergence, just manifesting here as a port-selection failure instead of a route-matching failure. It is **not** a new, independent bug in this run.

Per the ledger, this exact `TestApplicationGateway` failure signature (`"no port is matching label"`) hasn't appeared before, but the broader class of issue — NI activation racing ahead of device port/DPC convergence — has been a known recurring problem in `TestAppRoutingSuite` since at least 2026-11-22 (affecting `TestLocalNIWithMultiplePorts` on 2026-11-22 and 2026-11-23, and now this run).

## [2026-11-23 -- 0.0.0-14.5-stable-e70cea0b (run #44)](https://github.com/lf-edge/eve/actions/runs/45109187699)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/44/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Timed out after 600.001s.
Expected to satisfy: Default route fails over to ethernet3 and HTTP server route to ethernet2
networkID:"f4df7be2-a989-4ad9-885e-83fac6611ebb"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"ethernet0"  ports:"ethernet0"  ports:"ethernet1"  ports:"ethernet2"  ports:"ethernet3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  ipAssignments:{macAddress:"02:16:3e:00:02:00"  ipAddress:"10.50.0.2"}  vifs:{vifName:"nbu1x1"  macAddress:"02:16:3e:00:02:00"  appID:"774660ed-ebbd-4342-976b-39ec94f461e4"}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByAppUUID:"867e977b-e7b4-4b57-82db-632cba016545"  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByAppUUID:"867e977b-e7b4-4b57-82db-632cba016545"  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByAppUUID:"867e977b-e7b4-4b57-82db-632cba016545"  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByAppUUID:"867e977b-e7b4-4b57-82db-632cba016545"  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}}  state:ZNETINST_STATE_ONLINE  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"10.40.40.1"  port:"ethernet3"}  ip_routes:{destination_network:"10.88.88.0/24"  gateway:"172.22.10.1"  port:"ethernet0"}  ip_routes:{destination_network:"10.40.40.0/24"  port:"ethernet3"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"ethernet0"}  ip_routes:{destination_network:"172.28.20.0/24"  port:"ethernet1"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"ethernet2"}
```

##### Claude's conclusion

###### Root cause

Live inspection of the paused device confirms the NI's two label-routed static routes diverged after `eth0` was set `AdminUp=false`: the "internet" route (gateway-ping probe) failed over to `ethernet3` almost instantly, but `/run/zedrouter/NetworkInstanceStatus/*.json` and `ip route show table 801` both show the "httpserver" route (TCP probe to `10.88.88.70:80`) still pinned to the dead `ethernet0` at the moment of timeout. The zedrouter log pinpoints why: `PortProber` didn't flip the httpserver route to `ethernet2` until `05:08:56` (`"Changing port from ethernet0 to ethernet2 ... (UP count = 1)"`), which is **11m33s** after Phase 2 began at `04:57:23` — 1m33s past the test's 10-minute `failoverTimeout`. This isn't a race; it's arithmetic baked into `PortProber`'s `DefaultConfig()` (`pkg/pillar/portprober/portprober.go`): user-defined (TCP) probes run at `NHProbeInterval * NHToUserProbeRatio` = 15s × 10 = 150s, and require `MaxContFailCnt`+1 = 5 consecutive failures before declaring DOWN, i.e. a deterministic ~12.5-minute detection floor that the test's 10-minute budget can't accommodate — unlike the gateway-ping route, which gets fast "sudden change" detection. This is a different failure mode than the other failure in tonight's run (`TestDNSFunctionality`'s DNS-not-available race) and than 2026-11-21's root cause (NI startup convergence/`niHasError` false-positive), so no shared cause there. However, 2026-11-22's ledger entry for this same test explicitly cites "PortProber logs" as giving "a conclusive timeline for the root cause," strongly suggesting the identical slow-TCP-probe-convergence issue was already found the prior night — so this looks like a recurring, deterministically-reproducible issue since at least 2026-11-22, likely needing either a longer `failoverTimeout` in the test or a faster detection path for user-probe-based NI routes.

## [2026-11-22 -- 0.0.0-14.5-stable-e70cea0b (run #39)](https://github.com/lf-edge/eve/actions/runs/44983074033)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/39/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Timed out after 600.000s.
Expected to satisfy: Default route fails over to ethernet3 and HTTP server route to ethernet2
networkID:"296bb95b-0c56-4dfd-af1d-c7f99a122002"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"ethernet0"  ports:"ethernet0"  ports:"ethernet1"  ports:"ethernet2"  ports:"ethernet3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  ipAssignments:{macAddress:"02:16:3e:00:02:00"  ipAddress:"10.50.0.2"}  vifs:{vifName:"nbu1x1"  macAddress:"02:16:3e:00:02:00"  appID:"ca6aff20-3cf4-4b5e-b567-f281efe05861"}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByAppUUID:"22548feb-4b01-460a-9ccc-8dee8ff35024"  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByAppUUID:"22548feb-4b01-460a-9ccc-8dee8ff35024"  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByAppUUID:"22548feb-4b01-460a-9ccc-8dee8ff35024"  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}}  assignedAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByAppUUID:"22548feb-4b01-460a-9ccc-8dee8ff35024"  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}}  state:ZNETINST_STATE_ONLINE  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"10.40.40.1"  port:"ethernet3"}  ip_routes:{destination_network:"10.88.88.0/24"  gateway:"172.22.10.1"  port:"ethernet0"}  ip_routes:{destination_network:"10.40.40.0/24"  port:"ethernet3"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"ethernet0"}  ip_routes:{destination_network:"172.28.20.0/24"  port:"ethernet1"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"ethernet2"}
```

##### Claude's conclusion

That background `evetest sdn logs` grep was killed after timing out — not needed though, since the device-side `PortProber` logs already gave a conclusive timeline for the root cause I reported above.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```

Timed out after 420.001s.
Expected to satisfy: All four ports have expected DNS servers; eth3 has DNS resolution error; DPC is healthy
machineArch:"x86_64"  cpuArch:"x86_64"  platform:"x86_64"  ncpu:4  memory:7814  storage:63153  powerCycleCounter:-1  minfo:{manufacturer:"QEMU"  productName:"Standard PC (Q35 + ICH9, 2009)"  version:"pc-q35-11.0"  serialNumber:"LTO96YZ8"  UUID:"Not Settable"  biosVendor:"EDK II"  biosVersion:"unknown"  biosReleaseDate:"02/02/2022"}  network:{macAddr:"da:39:78:d0:19:f2"  devName:"ethernet0"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795324252  nanos:785570729}}  localName:"eth0"  proxy:{}}  network:{macAddr:"1e:68:56:62:e1:30"  devName:"ethernet1"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{timestamp:{seconds:1795324192  nanos:745511700}}  localName:"eth1"  proxy:{}}  network:{macAddr:"ce:30:0f:9c:43:d9"  devName:"ethernet2"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1795324252  nanos:781094053}  severity:SEVERITY_ERROR}  localName:"eth2"  proxy:{}}  network:{macAddr:"d6:42:ef:26:d8:c8"  devName:"ethernet3"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  ipv4_up:true  uplink:true  networkErr:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network"  timestamp:{seconds:1795324252  nanos:780652594}  severity:SEVERITY_ERROR}  localName:"eth3"  proxy:{}}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet0"  members:"ethernet0"  usedByBaseOS:true  ioAddressList:{macAddress:"da:39:78:d0:19:f2"}  usage:PhyIoUsageMgmtOnly}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet1"  members:"ethernet1"  usedByBaseOS:true  ioAddressList:{macAddress:"1e:68:56:62:e1:30"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet2"  members:"ethernet2"  usedByBaseOS:true  ioAddressList:{macAddress:"ce:30:0f:9c:43:d9"}  usage:PhyIoUsageMgmtAndApps}  assignableAdapters:{type:PhyIoNetEth  name:"ethernet3"  members:"ethernet3"  usedByBaseOS:true  ioAddressList:{macAddress:"d6:42:ef:26:d8:c8"}  usage:PhyIoUsageMgmtOnly}  dns:{DNSservers:"10.35.4.25:53"  DNSservers:"10.35.0.25:53"  DNSservers:"10.35.1.25:53"}  storageList:{device:"nbd8"}  storageList:{mountPath:"/persist/certs"}  storageList:{mountPath:"/persist/vault/containerd"}  storageList:{device:"nbd9"}  storageList:{mountPath:"/persist/clear"}  storageList:{device:"nbd11"}  storageList:{mountPath:"/persist/clear/volumes"}  storageList:{mountPath:"/hostfs"  total:265}  storageList:{device:"nbd4"}  storageList:{mountPath:"/persist/newlog"}  storageList:{mountPath:"/persist/tmp"}  storageList:{device:"nbd14"}  storageList:{mountPath:"/persist/vault/downloader"}  storageList:{device:"nbd0"}  storageList:{mountPath:"/persist/pubsub-large"}  storageList:{device:"nbd13"}  storageList:{device:"vda3"  total:512  partitionLabel:"IMGB"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30053"}  storageList:{mountPath:"/persist/agentdebug"}  storageList:{mountPath:"/persist/ingested"}  storageList:{device:"nbd7"}  storageList:{device:"vda1"  total:36  partitionLabel:"EFI System"  partitionTypeGuid:"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30051"}  storageList:{device:"nbd15"}  storageList:{mountPath:"/persist/log"}  storageList:{device:"nbd3"}  storageList:{device:"vda4"  total:1  partitionLabel:"CONFIG"  partitionTypeGuid:"13307e62-cd9c-4920-8f9b-91b45828b798"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30054"}  storageList:{device:"nbd12"}  storageList:{mountPath:"/persist/vault"}  storageList:{mountPath:"/persist/vault/volumes"}  storageList:{mountPath:"/persist/checkpoint"}  storageList:{device:"vda"  total:65536}  storageList:{device:"vda2"  total:512  partitionLabel:"IMGA"  partitionTypeGuid:"5dfbf5f4-2848-4bac-aa5e-0d9a20b745a6"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30052"}  storageList:{mountPath:"/config"  total:1}  storageList:{mountPath:"/persist/patchEnvelopesUsageCache"}  storageList:{mountPath:"/persist/status"}  storageList:{mountPath:"/persist/containerd-system-root"}  storageList:{device:"vda9"  total:64473  partitionLabel:"P3"  partitionTypeGuid:"5f24425a-2dfa-11e8-a270-7b663faccc2c"  partitionUuid:"ad6871ee-31f9-4cf3-9e09-6f7a25c30059"}  storageList:{mountPath:"/persist"  total:63153  storageLocation:true}  storageList:{mountPath:"/persist/vault/verifier"}  storageList:{device:"nbd6"}  storageList:{mountPath:"/persist/netdump"}  storageList:{mountPath:"/"  total:3907}  storageList:{device:"nbd10"}  storageList:{device:"nbd5"}  storageList:{device:"nbd2"}  storageList:{device:"nbd1"}  storageList:{mountPath:"/persist/patchEnvelopesCache"}  storageList:{mountPath:"/persist/memory-monitor/output"}  bootTime:{seconds:1795323762}  swList:{activated:true  partitionLabel:"IMGA"  partitionDevice:"/dev/vda2"  partitionState:"active"  status:INSTALLED  shortVersion:"0.0.0-14.5-stable-e70cea0b-kvm-amd64"  downloadProgress:100  userStatus:UPDATED}  swList:{partitionLabel:"IMGB"  partitionDevice:"/dev/vda3"  partitionState:"unused"  status:INITIAL}  HostName:"56482f2c-4094-486d-8ffe-b19bfd0f89ac"  lastRebootReason:"NORMAL: First boot of device - at 2026-11-22T05:03:18.573176768Z"  lastRebootTime:{seconds:1795323798  nanos:573176768}  systemAdapter:{status:{version:1  key:"zedagent"  timePriority:{seconds:1795323877  nanos:319752750}  lastSucceeded:{seconds:1795324252  nanos:785634474}  ports:{ifname:"eth0"  name:"ethernet0"  isMgmt:true  dhcpType:4  subnet:"172.30.0.0/24"  domainname:"test."  proxy:{}  macAddr:"da:39:78:d0:19:f2"  IPAddrs:"172.30.0.123"  defaultRouters:"172.30.0.1"  dns:{DNSservers:"10.35.5.25"  DNSservers:"10.35.0.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795324252  nanos:785570729}}  usage:PhyIoUsageMgmtOnly  networkUUID:"786ec294-67c1-46b3-ab58-9da1b43b7e87"  cost:2  mtu:1500}  ports:{ifname:"eth1"  name:"ethernet1"  isMgmt:true  dhcpType:4  subnet:"172.30.1.0/24"  domainname:"test."  proxy:{}  macAddr:"1e:68:56:62:e1:30"  IPAddrs:"172.30.1.42"  defaultRouters:"172.30.1.1"  dns:{DNSservers:"10.35.6.25"  DNSservers:"10.35.1.25"  DNSservers:"10.35.2.25"  DNSdomain:"test."}  up:true  err:{timestamp:{seconds:1795324192  nanos:745511700}}  usage:PhyIoUsageMgmtAndApps  networkUUID:"82580985-c621-48b6-9c61-e4ea1ee9a95f"  cost:2  mtu:1500}  ports:{ifname:"eth2"  name:"ethernet2"  isMgmt:true  dhcpType:4  subnet:"172.30.2.0/24"  domainname:"test."  proxy:{}  macAddr:"ce:30:0f:9c:43:d9"  IPAddrs:"172.30.2.146"  defaultRouters:"172.30.2.1"  dns:{DNSservers:"10.35.7.25"  DNSservers:"10.35.3.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth2 with src IP 172.30.2.146: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": interface eth2: no DNS server available"  timestamp:{seconds:1795324252  nanos:781094053}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtAndApps  networkUUID:"a8e65b6e-8843-435a-b84e-41bea7fd5f12"  cost:1  mtu:1500}  ports:{ifname:"eth3"  name:"ethernet3"  isMgmt:true  free:true  dhcpType:4  subnet:"172.30.3.0/24"  domainname:"test."  proxy:{}  macAddr:"d6:42:ef:26:d8:c8"  IPAddrs:"172.30.3.10"  defaultRouters:"172.30.3.1"  dns:{DNSservers:"10.35.4.25"  DNSdomain:"test."}  up:true  err:{description:"All attempts to connect to https://adam.evetest:443/api/v2/edgedevice/ping failed: send via eth3 with src IP 172.30.3.10: Get \"https://adam.evetest:443/api/v2/edgedevice/ping\": dial tcp: lookup adam.evetest on 10.35.1.25:53: skipped nameserver 10.35.1.25: DNS server is from a different network"  timestamp:{seconds:1795324252  nanos:780652594}  severity:SEVERITY_ERROR}  usage:PhyIoUsageMgmtOnly  networkUUID:"a9c079d2-0f8d-4f66-ada7-25aefcdb3141"  mtu:1500}}}  HSMStatus:NOTFOUND  HSMInfo:"Not Available"  dataSecAtRestInfo:{status:DATASEC_AT_REST_DISABLED  info:"TPM is either absent or not in use"  vaultList:{name:"Application Data Store"  status:DATASEC_AT_REST_DISABLED  vaultErr:{description:"TPM is either absent or not in use"  timestamp:{seconds:1795323865  nanos:49850321}  severity:SEVERITY_ERROR}  pcrStatus:PCR_DISABLED  unlock_method:VAULT_UNLOCK_METHOD_NO_TPM}}  sec_info:{sha_root_ca:"\x1f\x0f\xfbvt\xb9O\xfb\x03\x06{\n\xb7.G\xab\xbd\xb9}\xe1;T\x1c\xf8\x01\x9en\xce\xec宋"}  configItemStatus:{configItems:{key:"agent.nim.debug.loglevel"  value:{value:"debug"}}  configItems:{key:"agent.nim.debug.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"app.allow.vnc"  value:{value:"true"}}  configItems:{key:"debug.default.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.default.remote.loglevel"  value:{value:"debug"}}  configItems:{key:"debug.enable.console"  value:{value:"true"}}  configItems:{key:"debug.enable.ssh"  value:{value:"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC+H1RQUqHjFBJgGpslC73XsLz8Fg5WpNPble9naKyWz1Um8D2bOtQK/yguCImPeBYcH7/73z8dtC6d+dT0UF26+o7Vh6RN/U2X/5nkaZr7oM5QwwZTsD7Nd2Szww9wrRhXvpV0aFgUBDM9BIF1qBQxLNd+Jp8uttrgF3zj/cm7+SXllG54sv8WFBMfTX7J8cQ1jxLyp/Sc6PXK0zBaVzZwhmCCmI6CIzJK6ahMRgXm2vSP6doYibkB3ETSskaCXSHxDiZoaQK2ZY+GqNZkUusbau43MXVPTiJknXqUcmXhQmwyMSltQ3G54jcgn4TDObSQnW7vGdLI7zIEAHnk5D1BmKzQUBh5aRLdhBtb6T3uvVtAqGgnXWKD+d2GjMiy4G31zfIlArvC3G8LxwsDoxQL0XKaFjnEmXIptVXC68zq+laIM8YGDDOCEc6RfczP7lA4p6rv0gQUfTNqy0P3a4ulvIDb4hET1Gkh+Azkuw1do9NIhXPxDBmPdkTnKwJv6XelpdCPCw1QT5o7WdOkUgorf/e03jGDnnn1QBWpSPB9gLB/oDmT/Gzm8tCYaq7ggwYUq1fSMBvnbFaclH1KVcC2Gwn8UPLt9HHa/mGywuISZYl3gy7ztlKyAjHEZH053U7I8OaMvv/CFo9aR4Teeb5848REZYAes+yJIz3lJV1K5Q=="}}  configItems:{key:"newlog.allow.fastupload"  value:{value:"true"}}  configItems:{key:"timer.config.interval"  value:{value:"5"}}  configItems:{key:"timer.download.retry"  value:{value:"60"}}  configItems:{key:"timer.location.app.interval"  value:{value:"20"}}  configItems:{key:"timer.location.cloud.interval"  value:{value:"300"}}  configItems:{key:"timer.metric.interval"  value:{value:"20"}}  configItems:{key:"timer.port.testduration"  value:{value:"10"}}  configItems:{key:"timer.port.testinterval"  value:{value:"60"}}  configItems:{key:"timer.test.baseimage.update"  value:{value:"60"}}}  last_boot_reason:BOOT_REASON_FIRST  hardware_watchdog_present:true  capabilities:{HWAssistedVirtualization:true  IOVirtualization:true}  state:ZDEVICE_STATE_ONLINE  storage_info:{pool_name:"/persist"  storage_type:STORAGE_TYPE_INFO_EXT4  storage_state:STORAGE_STATUS_ONLINE  disks:{disk_name:{name:"/dev/vda9"  serial:"unknown"}  status:STORAGE_STATUS_ONLINE  smart_status:"failed"}}  attestation_info:{state:ATTESTATION_STATE_COMPLETE  error:{description:"[ATTEST] No escrow data"  timestamp:{seconds:1795323874  nanos:967292424}  severity:SEVERITY_ERROR}}  api_capability:API_CAPABILITY_CELLULAR_ATTACH_CONFIG  optional_capabilities:{}
```

##### Claude's conclusion

###### Root cause

Phase 1 of `TestDNSFunctionality` never satisfies its predicate because **ethernet2** repeatedly reports a connectivity error of `interface eth2: no DNS server available`, even though its own `DevicePort.dns.DNSservers` consistently lists both valid DNS servers (`10.35.7.25` static + `10.35.3.25` DHCP) — the test only expects eth3 (the deliberately-broken port) to have an error, so the `Eventually` loop keeps timing out over the full 420s/5-plus-minute budget.

Live log evidence from `/run/nim/DeviceNetworkStatus/global.json` and the nim debug log shows this is **not transient**: at 05:11:52, 05:12:52, 05:13:52 and 05:14:52 (once per DPC-verify cycle), nim's `TestConnectivity`/`SendOnIntf` fails eth2 with `types.DNSNotAvailError` (raised by `controllerconn.prepareHTTPClientConfig` when `types.GetDNSServers()` returns zero entries for eth2), yet the `DeviceNetworkStatus` published milliseconds later in that *same* verify cycle already shows eth2's `DNSServers` populated with both entries. This points to a real timing race in EVE's own DNS-verification path — `dpcmanager.updateDNS()`/`netmonitor.GetInterfaceDNSInfo()` samples a stale/empty per-interface resolv.conf view (the boot-time log even shows `"No resolv.conf for eth2"` entries) right before the connectivity probe runs, so the probe for eth2 fails every single retest cycle even though the DNS data it needs is correct and available. eth0/eth1/eth3 never exhibit this: eth0 and eth1 reach `LastSucceeded` normally, and eth3's error is the expected one (bad DNS server, different-network skip).

This does not match any failure in the current run's earlier history (TestDNSFunctionality is the first test in this suite run), and it does not appear in `live-ledger.md`, which only covers 2026-11-20 and 2026-11-21 and has no prior mention of `TestDNSFunctionality` or this DNS-availability race — so this looks like a newly-observed, reproducible EVE-side bug rather than a known/recurring flake or a test-harness defect.

## [2026-11-21 -- 0.0.0-14.5-stable-b4cd0a12 (run #34)](https://github.com/lf-edge/eve/actions/runs/44863882597)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/34/)

### TestAppRoutingSuite: failure analysis

#### TestLocalNIWithMultiplePorts

##### Failure

```

Told to stop trying after 2.116s.
Stop waiting for: NI ONLINE with both static routes via ethernet0 and all connected routes present
Network instance is in error state
networkID:"e885d244-90d9-4cc1-8e71-c71bfeff1674"  networkVersion:"1"  instType:2  displayname:"multi-port-ni"  activated:true  CurrentUplinkIntf:"eth0"  ports:"eth0"  ports:"eth1"  ports:"eth2"  ports:"eth3"  bridgeNum:1  bridgeName:"bn1"  bridgeIPAddr:"10.50.0.1"  ipAssignments:{macAddress:"00:16:3e:06:00:01"  ipAddress:"10.50.0.1"}  networkErr:{description:"IP Route: {dst=0.0.0.0/0, gw=<nil>, port=internet, probe={enabledGwPing=true, gwPingMaxCost=5, userProbe=<none>}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port\nIP Route: {dst=10.88.88.0/24, gw=<nil>, port=httpserver, probe={enabledGwPing=true, gwPingMaxCost=0, userProbe=tcp://10.88.88.70:80}, preferLowerCost=true, preferStrongerWwanSignal=false} is not matching any port"  timestamp:{seconds:1795236601  nanos:313267473}  severity:SEVERITY_ERROR}  state:ZNETINST_STATE_ERROR  mtu:1500  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"192.168.30.1"  port:"eth2"}  ip_routes:{destination_network:"0.0.0.0/0"  gateway:"172.22.10.1"  port:"eth0"}  ip_routes:{destination_network:"172.22.10.0/24"  port:"eth0"}  ip_routes:{destination_network:"192.168.30.0/24"  port:"eth2"}
```

##### Claude's conclusion

###### Root cause analysis

Live inspection shows the NI genuinely recovered on its own: the current `/run/zedrouter/NetworkInstanceStatus/e885d244-....json` on the device (modified at 04:52:15, ~2m13s after the failure at 04:50:02) now shows `"Error":""`, both static routes resolved to `SelectedPort:"ethernet0"`, and all four port subnets present in `CurrentRoutes` — exactly what the test is waiting for. The device's logs pinpoint why it took that long: at 04:51:51 zedrouter was still logging `IP Route: {... port=internet ...} is not matching any port` and `{... port=httpserver ...} is not matching any port`, and the `NetworkInstanceStatus` diff at that moment shows the kernel/zedrouter route state was still churning — `CurrentRoutes` transiently contained *three* simultaneous `0.0.0.0/0` entries (via `ethernet3`, `ethernet2`, and `ethernet1`), including bogus default routes on ports (eth1, eth2) that by design (per the test's own topology comment) should never have outside/default reachability. This is a startup convergence race: four differently-configured ports (two DHCP, two static) were brought up together with a brand-new NI, and until the route/port state settled (~2 minutes), the shared-label route resolver saw an inconsistent/incomplete picture and flagged the NI as `ERROR`. The test's `niHasError` `StopIf` callback (evetest/tests/networking/helpers_test.go:33) treats the very first sighting of `ZNETINST_STATE_ERROR` as fatal, so `Eventually` bailed after only 2.1s instead of tolerating this transient convergence window — `TestPropagatedRoutes`, which ran immediately before in this same suite run, passed cleanly, so this isn't shared with an earlier failure in the run. This specific test doesn't appear in `live-ledger.md` (which only has one prior night, 2026-11-20, and doesn't mention `TestLocalNIWithMultiplePorts` or `TestAppRoutingSuite`), so it's not a confirmed recurring/known issue yet, though it echoes the same general theme as that night's `TestMgmtTrafficRoutedViaApp` failure (slow convergence of network-port state after a config change outrunning the test's wait/fail logic).

### TestStorageSuite: failure analysis

#### TestVolumes

##### Failure

```

Told to stop trying after 0.021s.
Stop waiting for: volume v-vmdk is created
Volume reports an error: Found error in content tree v-vmdk-image attached to volume v-vmdk: Retry download in 1m0s: v-vmdk.vmdk failed: lookupDatastoreConfig(479a4390-6a97-4442-9e05-08740d4aa16d) error: Get(zedagent/DatastoreConfig) unknown key 479a4390-6a97-4442-9e05-08740d4aa16d
uuid:"ccc21634-0756-418d-89cd-c257859ccfc9" displayName:"v-vmdk" usage:{createTime:{seconds:-62135596800} refCount:1 lastRefcountChangeTime:{seconds:1795237353 nanos:860599180}} state:DOWNLOAD_STARTED volumeErr:{description:"Found error in content tree v-vmdk-image attached to volume v-vmdk: Retry download in 1m0s: v-vmdk.vmdk failed: lookupDatastoreConfig(479a4390-6a97-4442-9e05-08740d4aa16d) error: Get(zedagent/DatastoreConfig) unknown key 479a4390-6a97-4442-9e05-08740d4aa16d" timestamp:{seconds:1795237355 nanos:674388261} severity:SEVERITY_NOTICE entities:{entity:ENTITY_CONTENT_TREE entity_id:"5b157b6e-d1bf-473f-a771-d9c785fd65ee"} retry_condition:"Will retry in 1m0s; have retried 0 times"}
```

##### Claude's conclusion

###### Root cause

The volume `v-vmdk` hit a one-time, self-healing race at creation time, and the test harness treated that transient blip as fatal.

Live/log evidence:
- At **05:02:35** the content tree first entered `DOWNLOAD_STARTED`, and by **05:02:37** it logged `lookupDatastoreConfig(479a4390-...) error: Get(zedagent/DatastoreConfig) unknown key` — i.e. the downloader's own pubsub subscription to `zedagent/DatastoreConfig` hadn't yet received the datastore object that zedagent/volumemgr had just created in the same initial config-apply batch.
- The volume **self-healed immediately**: `DOWNLOAD_STARTED -> LOADING` at 05:02:41 and `LOADING -> CREATED_VOLUME` at 05:02:43 — confirmed live too, since `evetest eve ssh` shows `/run/zedagent/DatastoreConfig/479a4390-...json` present and correctly populated (written at 05:02, well before the pause).
- The test's `Eventually(v.updates).Should(Receive(...).StopIf(volumeHasError))` for `v-vmdk` only started draining its buffered channel after the earlier `v-docker`/`v-qcow2`/`v-qcow` waits finished (~05:06:50). The first buffered message it dequeued was the stale `DOWNLOAD_STARTED` update carrying that transient error (`timestamp:1795237355` = 05:02:35), and `StopIf(volumeHasError)` fires on `Match`, immediately returning `gomega.StopTrying` — so `Eventually` aborts right there and never gets to the later `CREATED_VOLUME` message that was already sitting right behind it in the channel buffer.

So the actual EVE-side event was a harmless, already-recovered pubsub-propagation race (downloader momentarily racing zedagent's datastore-config publish), and the test failure is a pre-existing gap in `StopIf(volumeHasError)`/`volumeHasError` in `evetest/tests/storage/volumes_test.go` and `matchers.StopIf`: it doesn't tolerate a transient error that the volume subsequently clears.

This does **not** share a cause with any other failure in this run (TestVolumes is the only test that ran), and it is not in the live-ledger (which only has one prior dated entry, 2026-11-20, for unrelated suites/tests) — this looks like a first-seen flake. It is also unrelated to the two most recent commits on this branch (`b4cd0a126`/`534055411`, "keep loaded content when only its URL changes"): those only affect `handleContentTreeModify`'s behavior for content trees already in `LOADED` state reacting to a config *Modify*, whereas `v-vmdk` was going through its very first `Create` here and never reached `LOADED` before the transient error, so that code path was never exercised.

## [2026-11-20 -- 0.0.0-14.5-stable-be30b7fb (run #29)](https://github.com/lf-edge/eve/actions/runs/44746514937)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/29/)

### TestDeviceConnectivitySuite: failure analysis

#### TestMgmtTrafficRoutedViaApp

##### Failure

```

Timed out after 180.000s.
EVE should get device metrics through to the controller via the app-routed management path (mgmt path migrated to the gateway app)
Expected
    <<-chan *metrics.DeviceMetric | len:0, cap:100>: 0x11bf8a46b260
to receive something.
```

##### Claude's conclusion

All previous tests in this suite run passed — no shared earlier failure. I have enough evidence now.

**Root cause:** The migrated DPC (eth1 switching from DHCP to the static `10.60.20.5/24` config with gateway `10.60.20.150` and DNS server `10.16.16.25`) was computed correctly by nim at 14:21:53, but nim's DPC reconciler did not actually recreate the eth1 `dhcpcd` client item (the one that programs the real DNS server into the OS) until **14:25:18** — about 3.5 minutes later, and only after the test had already paused on failure at 14:24:55. In the interim, zedagent repeatedly failed to resolve/reach `adam.evetest` with the telltale error `interface eth1: no DNS server available`, exactly matching nim's own DPC test result (`LastError:interface eth1: no DNS server available`) the whole time, even though the DPC's `DhcpConfig` for eth1 already listed `DNSServers:[10.16.16.25]` from the start. Live investigation after the pause confirms this: eth1 now has the correct DNS server, DNS/ping/HTTPS to the controller all work fine (`nslookup adam.evetest` resolves, `ping`/`curl` to the controller succeed), and `DeviceNetworkStatus` shows `LastSucceeded: 14:26:30` — i.e. everything self-healed once nim finally finished applying the reconfiguration, well past the test's 3-minute (`infoTimeout`) budget for the metrics wait. This looks like a nim DPC-reconciler delay/stall in actually committing a DHCP→static port-config change to the OS network stack, not a problem with the test's gateway-app NAT/routing setup (SSH, routing, and MASQUERADE on the app were all confirmed fine earlier in the run). No earlier failure in this suite run shares this cause (all prior subtests passed), and no PR diff or known-issue ledger entry was provided to check against, so I can't say whether it's a recurring/known issue.

### TestHardwareSuite: failure analysis

#### TestUSBFlashDriveHotplug

##### Failure

```
BuildImage "lfedge/eve:0.0.0-14.5-stable-be30b7fb-kvm-amd64" failed: rpc error: code = Unknown desc = failed to build EVE image for device "hardware-dev": failed to create device image dir "/root/.evetest/images/eve-92543bfc-hardware-dev": mkdir /root/.evetest/images/eve-92543bfc-hardware-dev: no space left on device
```

##### Claude's conclusion

Stable at 46%/17G free. I have enough to write up the finding.

###### Root cause

The failure happened at the very start of the suite (gotest.json shows the evetest gRPC server coming up at `14:41:11.328`, then the `BuildImage` RPC failing one second later at `14:41:11.403`), meaning the very first image-directory creation attempt (`/root/.evetest/images/eve-92543bfc-hardware-dev`) hit `ENOSPC` before any device or SDN was even created (`evetest eve --help`-driven checks confirm "No EVE devices found"). That directory lives inside the `evetest` container's own writable overlay layer (its bind mounts only cover `/home/lf-edge/.evetest`, `/home/lf-edge/.cache/go-build`, `/home/lf-edge/.linuxkit/cache`, etc. — not `/root/.evetest`), which is backed by the host's `/` filesystem. Right now, barely 90 seconds later, that same filesystem is only 46% used with 17G free, inodes are nowhere near exhausted, and `docker images`/cache sizes on host (go-build cache 3.6G, two evetest images ~3.4G combined) don't come close to filling a 30G disk — so the ENOSPC was a transient disk-pressure spike at the exact moment this container's entrypoint tried to create its image dir, not a sustained/genuine capacity shortfall. I can't pin down the other consumer of that transient space (couldn't run `docker system df`/`docker info`/`docker exec` here — those require approval I don't have in this read-only investigation), but the recent `b1f4f706e` change shows this host's CI workflow runs `docker system prune --all --force --volumes` and `sudo rm -fr ~/.linuxkit` as part of "clean stale state from previous runs," so a slow-draining prune/cleanup from a prior job overlapping with this job's startup is the most plausible explanation. This is the only test that ran in this suite instance (no earlier failure in this run to compare against), and I have no memory/ledger record of this specific ENOSPC pattern recurring before, so I can't confirm it's a known recurring issue — it looks like an environmental/host disk-pressure race rather than a bug in the test or in EVE itself.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNIUplinkFlap

##### Failure

```

Timed out after 300.001s.
The function passed to Eventually failed at /evetest/tests/networking/uplink_flap_test.go:352 with:
Unexpected error:
    <*fmt.wrapError | 0x9490ada6e20>: 
    unable to reach app "2e0d7642-3686-4a55-ad54-7719098ffd20" SSH on device "edge-dev": no reachable endpoint among [172.20.21.42:2222]
    {
        msg: "unable to reach app \"2e0d7642-3686-4a55-ad54-7719098ffd20\" SSH on device \"edge-dev\": no reachable endpoint among [172.20.21.42:2222]",
        err: <*errors.errorString | 0x9490a525a50>{
            s: "no reachable endpoint among [172.20.21.42:2222]",
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

This failure happened in Phase 1 (baseline), before any uplink flap was ever injected — the test's own checkpoints show `phase1-app-running` was reached at 15:33:09, after which it spent the full 5-minute SSH-readiness `Eventually` failing until timeout at 15:38:09. Live inspection confirms the guest VM itself never finished bringing up networking:

- EVE's own `ZInfoApp` for the app shows `RUNNING` with a `network` block that has **no IP address at all** (`AppIPAddr:""`, `IPv4Assigned:false` in `DomainStatus`), so the SSH port-forward (2222→22) had nothing to forward to — matching the "no reachable endpoint" error exactly.
- The NI's bridge (`bn1`)/vif (`nbu1x1`) side is healthy: dnsmasq is running, the NI is online, and `ip addr`/`brctl show` confirm `nbu1x1` is correctly enslaved to `bn1`.
- But traffic counters on `nbu1x1` show `RxPkts` frozen at 12 packets from first boot through the entire 5‑minute wait (and still only ~1KB received 10 minutes later) — the guest never sent a DHCP discover or any other traffic onto the bridge.
- The app's console log (via `newlog`) shows the kernel booting cleanly through `Mounting root: ok.` and printing the "Welcome to Alpine Linux 3.24" login banner, then **nothing further** — no OpenRC/cloud-init/dhcpcd output at all, consistent with the guest's init/cloud-init sequence stalling right after reaching the console prompt and never configuring `eth0`.

So the proximate cause is the Alpine cloud-init guest failing to bring up its network (and thus never reaching cloud-init/sshd), not a zedrouter/dnsmasq/EVE-side defect — all EVE-side state (port config, NI, dnsmasq) looks correct. All 9 other tests in this suite run passed; this is the only one using this pinned Alpine cloud qcow2 image with a real in-guest DHCP client, so the failure mode is isolated to that image/test. I don't have access to a known-issues ledger in this environment to confirm whether this specific hang is a recurring flake with the pinned Alpine cloud image, so I can't say whether it's previously known — but nothing in the live evidence points to a regression in the uplink-flap logic itself, since the failure occurred before phase 2 (the first flap) ever ran.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
BuildImage "lfedge/eve:14.5.0-lts-kvm-amd64" failed: rpc error: code = Unknown desc = failed to build EVE image for device "edge-dev": expected EVE image file "/root/.evetest/images/templates/.tmp-c56465bf857dac1feb40f5c0bdee0c02-1177405050/installer.raw.qcow2" not found: stat /root/.evetest/images/templates/.tmp-c56465bf857dac1feb40f5c0bdee0c02-1177405050/installer.raw.qcow2: no such file or directory
```

##### Claude's conclusion

###### Root cause

The failure happened during image build on the evetest-broker, before any EVE device was ever created (`evetest status` confirms "No EVE devices found"). The broker ran `docker run lfedge/eve:14.5.0-lts-kvm-amd64 -f qcow2 installer_raw` to produce the installer qcow2, and its captured output shows the real cause: after successfully creating the GPT partitions and FAT filesystems, the build hit `dd: error writing '/tmp/output.img': No space left on device`, so `installer.raw.qcow2` was never written — the "file not found" error reported by evetest is just a downstream symptom of that disk-full condition inside the broker's build container.

This is the only test that ran in this suite so far (no earlier failures in this run to share a cause with), and I found no known-issues/ledger file in the repo or in memory to check against, so I can't say whether this is a recurring issue. The broker itself runs on a separate remote host (10.208.13.244:50221) rather than this runner (whose own disk is only 46% used), so the space exhaustion is on that broker host/container and isn't inspectable with the `evetest eve`/`sdn` tools since no device was provisioned.
#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
BuildImage "lfedge/eve:0.0.0-14.5-stable-42a70aa5-kvm-amd64" failed: rpc error: code = Unknown desc = failed to build EVE image for device "edge-dev": failed to inspect docker image "lfedge/eve:0.0.0-14.5-stable-42a70aa5-kvm-amd64": Error response from daemon: No such image: lfedge/eve:0.0.0-14.5-stable-42a70aa5-kvm-amd64
```

##### Claude's conclusion

This confirms it directly: the broker tried to pull `lfedge/eve:0.0.0-14.5-stable-42a70aa5-kvm-amd64` and failed with containerd's content-store ingest write hitting **"no space left on device"** on the broker, which left no image to inspect/tag, producing the "No such image" error. This is the exact same broker-disk-exhaustion failure mode documented in the previous `TestEVEUpgradeKVMtoKVM` failure in this same run (also `no space left on device`, same remote broker at 10.208.13.244:50221), just manifesting during an image *pull* instead of a `dd` write during image *build*.

Root cause: the evetest-broker host has run out of disk space, and every subsequent test in this suite that needs to build/pull an EVE image on that broker fails as a downstream symptom. This failure shares the same root cause as the earlier `TestEVEUpgradeKVMtoKVM` failure in this run (both are `no space left on device` on the broker filesystem, just hit at different points in the broker's image pipeline — one during `dd` into `installer.raw.qcow2`, the other during a containerd content-store ingest write). No EVE device was created for this test either, consistent with the failure occurring purely in the broker's pre-provisioning image pipeline, not on the device itself.
