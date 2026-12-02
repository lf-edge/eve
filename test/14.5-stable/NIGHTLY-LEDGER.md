# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2026-12-02 -- 0.0.0-14.5-stable-8fba7abf (run #90)](https://github.com/lf-edge/eve/actions/runs/46806648741)

[Full report](https://lf-edge.github.io/eve/test/14.5-stable/runs/90/)

### TestAppNICsSuite: failure analysis

#### TestNetworkAdapterPassthrough

##### Failure

```
timed out after 30m0.000482286s (excluding download) waiting for app "8601f44f-f6fb-48aa-a648-71b477f07859" (passthrough-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

The app never leaves `RESOLVING_TAG` because the device can't reach the per-session image registry: `gotest.json` shows "`error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`" starting at 04:08:42, and this is still reproducing live 30+ minutes later — `evetest eve ssh curl http://192.168.170.2:5000/v2/` times out from the device every time, and a live `ping` from the device to `192.168.170.2` gets 100% loss, even though the gateway (`172.20.20.1`) responds instantly.

Critically, the registry itself is healthy and reachable: `evetest sdn ssh curl ...` to the same address succeeds instantly (HTTP 200) both from the SDN host netns and from inside the `network-network0` netns that the device's traffic is routed through. A live `tcpdump` on the SDN's uplink (`eth2`) while the device retried the connection shows its SYNs correctly egressing (masqueraded as `192.168.170.11`) but getting **zero** replies from `192.168.170.2:5000` across several retransmits — i.e. this is an asymmetric/selective packet-loss issue specific to the device's (NAT'd) data-plane flow to the registry, not a registry outage, not SDN misconfiguration (routes/NAT/ARP all check out cleanly), and not a resource issue (`broker status` shows the host at only 9% CPU, no swap, no overcommit).

I found no earlier entry in `live-ledger.md` for `TestNetworkAdapterPassthrough` or this registry-timeout signature — the only superficially similar `RESOLVING_TAG` entry in the ledger (2026-11-20, `TestDeviceConnectivitySuite`) is an unrelated datastore-config-lookup error, and the only other `TestAppNICsSuite`-adjacent DNS failure (run #85) was a different suite/subtest. So this does not appear to be a known/recurring issue — it looks like a new, as-yet-unexplained network-path problem between this device and its SDN-hosted registry, distinct from the NIC-passthrough logic the test is actually meant to exercise (RESOLVING_TAG happens during image pull, before passthrough is ever applied).
#### TestSRIOVInterfaceOrder

##### Failure

```
timed out after 30m0.001100565s (excluding download) waiting for app "c93a2783-4703-48c9-bae5-e45445f29cf9" (sriov-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This is an exact match of the live evidence pattern: the device can reach its default gateway (`172.20.20.1`) fine but gets 100% packet loss to the registry (`192.168.170.2`), while the SDN-side registry itself responds instantly (HTTP 200) when queried directly from the SDN host. Broker status shows the host healthy (76% RAM, no swap, load 11/96 CPUs), ruling out resource contention.

**Root cause:** Same failure as the earlier `TestNetworkAdapterPassthrough` failure in this same run — the app (`sriov-app`, uuid `c93a2783-...`) is stuck in `RESOLVING_TAG` because `volumemgr` can't pull its image: `gotest.json` logs the identical signature, `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, and live checks reproduce it exactly — `curl` to the registry times out from the device, `ping` to `192.168.170.2` gets 100% loss, yet the gateway (`172.20.20.1`) and the registry itself (verified reachable with HTTP 200 directly from the SDN) are both healthy. This is a path/NAT-specific asymmetric packet-loss issue between the device and its per-session registry, not a registry outage, not SDN misconfiguration, and not host overcommit (broker shows 76% RAM, no swap). This failure clearly shares the same root cause as the `TestNetworkAdapterPassthrough` failure earlier in this run — same error string, same device/SDN session, same unreachable registry IP pattern — and it is not yet present in `live-ledger.md` as a prior recurring issue, so this looks like a new (but currently shared, within-run) network-path bug rather than something specific to SR-IOV interface ordering, since the app never even got past the image pull before any NIC-passthrough logic would run.

### TestAppRoutingSuite: failure analysis

#### TestPropagatedRoutes

##### Failure

```
timed out after 30m0.000869483s (excluding download) waiting for app "20337210-deba-474d-95fb-0561413e503a" (multi-ni-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`TestPropagatedRoutes` isn't actually testing route propagation failure — it's blocked because the `multi-ni-app` app can never resolve its image tag. Live `app-info` shows it stuck in `RESOLVING_TAG` for the full 30 minutes with a recurring error: `error getting manifest: ...dial tcp 172.22.12.15:0->192.168.170.2:5000: i/o timeout` (the shared test-image registry/datastore, confirmed from Adam's `config.json`). Live diagnostics confirm this is still reproducing right now: `ping`/`curl` from the device to `192.168.170.2:5000` time out completely, while the exact same SDN NAT/forwarding path, when exercised directly on the SDN host (`ip netns exec network-network-eth0 curl ...`) or from the SDN host itself, succeeds instantly (200 OK) every time — and the registry/SDN host are otherwise idle (SDN load 0.02, no interface errors/drops, `evetest broker status` shows the shared Proxmox host at only 9% CPU and 75% RAM, so this isn't host overcommit). A paired tcpdump capture nails it down further: the device's SYN to `192.168.170.2:5000` (and its retransmits) are visible arriving at the SDN's internal bridge facing the device (`net-br-in-sdqqz`), but none of them ever egress via the SDN's uplink (`eth3`) toward the real registry — i.e. packets are being silently dropped somewhere inside the SDN emulator's own internal forwarding/NAT path specifically for this flow, intermittently (an earlier capture did show one device-triggered SYN successfully egress). This points to a flaky SDN-emulator forwarding/NAT bug (not an EVE pillar bug, and not a route-propagation defect, since the device correctly reaches other same-topology endpoints like `http-server-0`). This specific failure signature (stuck `RESOLVING_TAG` due to an SDN-forwarded registry pull timing out) does not match anything in `live-ledger.md` — the ledger's prior `RESOLVING_TAG`/datastore entries are a different, self-healing `DatastoreConfig` pubsub race (2026-11-21), so this is a new, previously-unseen failure mode, not a known recurring issue. There's only one test in this run's artifacts, so there's no shared cause with another failure in this same run.
#### TestLocalNIWithMultiplePorts

##### Failure

```
timed out after 30m0.000310711s (excluding download) waiting for app "541ecaeb-158e-41b9-a9ae-bc263a11c791" (multi-port-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This confirms the identical pattern to the prior failure: the SDN host and even its internal network namespace reach the registry instantly (200 OK), but the device itself times out on the exact same path. This is sufficient corroboration.

###### Root cause

`TestLocalNIWithMultiplePorts` failed with the identical signature as the earlier `TestPropagatedRoutes` failure in this same run: the app `multi-port-app` got stuck in `RESOLVING_TAG` because its image pull to the shared test registry at `192.168.170.2:5000` timed out (`dial tcp 172.22.10.15:0->192.168.170.2:5000: i/o timeout`), repeating every retry for the full 30 minutes. Live diagnostics right now reproduce the same split: `evetest eve ssh` from the device to `192.168.170.2:5000` still times out, while the identical request from the SDN host (both directly and via `ip netns exec network-network-eth0 curl ...`) succeeds instantly with `HTTP/1.1 200 OK` — meaning the registry and the SDN's internal routing/netns are healthy, and the failure is specific to traffic the device sends into the SDN's emulated path. `evetest broker status` shows the shared Proxmox host at 14% CPU and 75% RAM with no swap in use, ruling out host overcommit as the cause. This is the same root cause as the `TestPropagatedRoutes` failure already recorded in `live-investigation.md` for this run — a flaky SDN-emulator forwarding/NAT bug that silently drops device-originated packets toward the shared registry, not an EVE pillar defect. This specific signature doesn't match any entry in `live-ledger.md` (the ledger's prior `RESOLVING_TAG` entries are an unrelated, self-healing `DatastoreConfig` pubsub race from 2026-11-21), so this is a newly-observed failure mode shared across two tests in tonight's run rather than a previously-known recurring issue.
#### TestApplicationGateway

##### Failure

```
timed out after 30m0.002644078s (excluding download) waiting for app "68cf3705-cd3b-4019-8a15-9cf69163a708" (app-gw) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (15% CPU, no swap, plenty of memory), so this isn't an overcommit issue — consistent with the earlier investigations' conclusion.

###### Root cause

`TestApplicationGateway`'s `app-gw` app got stuck in `RESOLVING_TAG` for the full 30 minutes, retrying an image-manifest pull to the shared test registry at `192.168.170.2:5000` that kept hitting `dial tcp 172.22.12.127:0->192.168.170.2:5000: i/o timeout` (confirmed via live `app-info`, 14+ retries all failing identically). Live reproduction right now shows the same split already documented twice in `live-investigation.md` for this run: a `curl` to the registry from the device itself times out after 8s, while the identical request issued from the SDN host succeeds instantly (`http_code=200`, 6ms) — and `evetest broker status` shows the host at only 15% CPU with no swap in use, ruling out overcommit. This is the same root cause as the `TestPropagatedRoutes` and `TestLocalNIWithMultiplePorts` failures already investigated in this same run: a flaky SDN-emulator forwarding/NAT bug that intermittently drops device-originated packets destined for the shared registry, not an EVE pillar defect. Per `live-ledger.md`, prior `RESOLVING_TAG` entries are an unrelated, self-healing `DatastoreConfig` pubsub race (first seen 2026-11-21) — this specific SDN-forwarding-drop signature doesn't match any previous ledger entry, so it's a newly-observed failure mode affecting three different tests in tonight's run rather than a previously-known recurring issue.

### TestDatastoreSuite: failure analysis

#### TestLocalDatastore

##### Failure

```
timed out after 30m0.000316201s (excluding download) waiting for app "eab034c0-a11e-48fd-98e4-99929d38f05b" (local-datastore-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

The test failed because the device could never reach the registry mirror needed to pull the `lfedge/evetest-local-ds:1.0` app image, not because of anything in EVE or the test logic itself. Live evidence:

- Device logs show the app stuck in `RESOLVING_TAG` with `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` for the full 30 minutes.
- From the SDN VM itself, `curl http://192.168.170.2:5000/v2/` succeeds instantly (`200 OK`, registry healthy, responds to `/v2/` immediately).
- From the EVE device, the same request times out completely, and even raw ICMP ping to `192.168.170.2` gets 100% packet loss.
- Packet captures show the SYN leaving the device's `eth0`, traversing the SDN's internal netns routing correctly, and being properly masqueraded to `192.168.170.9` as it egresses the SDN's uplink `eth1` toward `192.168.170.2:5000` — but no SYN-ACK or any reply ever comes back for these *forwarded* connections, while locally-originated connections from the same SDN host/IP get answered in ~2ms every time.
- `conntrack` table is nearly empty (95/65536) and the broker host (`pve-kratos`) is not under resource pressure (9% CPU, 75% RAM, no swap), ruling out host overcommit or conntrack exhaustion as the cause.

This points to a connectivity/firewall gap specific to forwarded (NAT'd) traffic from this SDN instance's downstream device subnet to the registry-mirror infrastructure at `192.168.170.2:5000` — an environment/broker-networking issue, not an EVE or evetest code defect.

This is **not** the same root cause as the only other prior nightly failure in the ledger (that one was a CAS/containerd unpack stall on an overcommitted `farfalle` host, and a separate `v-docker` entry was a datastore-config lookup race, not a network timeout). This specific "forwarded traffic to the registry mirror is blackholed" symptom does **not** appear anywhere in `live-ledger.md`, so it looks like a new, previously-unseen failure mode rather than a known recurring issue.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 30m0.000323729s (excluding download) waiting for app "f8c3ad1d-4d51-48a0-895d-ce1c8b8b0aba" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence confirms a genuine network problem, not an EVE application bug. The device's app `lps-app` is stuck in `RESOLVING_TAG` because its image pull from the broker-provided docker.io registry mirror at `http://192.168.170.2:5000` (injected into this test's config at startup, per `gotest.json:16`) is repeatedly timing out: `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, first seen at 04:18:41 and still occurring live right now when I re-ran the same request from inside the device.

Packet capture on the SDN VM's uplink (`eth1`) shows the device's SYNs are correctly NAT'd/masqueraded (`192.168.170.13.<port> > 192.168.170.2.5000 [S]`) and leave the SDN toward the mirror, but **no SYN-ACK ever comes back**, retransmitted repeatedly (confirmed with `conntrack -L` showing a dozen+ stuck `SYN_SENT` flows to port 5000 from this device alone). Yet a `curl` issued directly from the SDN VM's own stack to the same `192.168.170.2:5000/v2/` succeeds instantly (200 OK, ~7ms) every time. So the mirror itself is up and the SDN's routing/NAT/firewall rules (`MASQUERADE` on `eth1`, no drop rules in `iptables`) are configured correctly — the asymmetry is specifically between locally-originated vs. forwarded/NAT'd traffic reaching this shared registry-mirror endpoint. The broker (`pve-kratos`) itself is not overcommitted (74% RAM, 11% CPU, no swap), ruling out general host-resource contention as the cause.

This exact test/failure (`TestLPSSuite/TestProfile`, or this registry-mirror timeout pattern) does not appear in the ledger before, so it is not a previously known/recurring issue — it looks like a new, infra-side problem with the broker's shared docker.io registry-mirror forwarding path rather than anything in the EVE/pillar code under test.
#### TestRadioSilence

##### Failure

```
timed out after 30m0.001005222s (excluding download) waiting for app "8d3d1334-36a9-4dc9-ad4c-68c18516296a" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (13% CPU, 75% RAM, no swap) — rules out broker contention as the cause here too, same as the TestProfile investigation.

###### Root cause

This failure is the **same root cause as the earlier `TestProfile` failure in this same suite run** (recorded in `live-investigation.md`): `lps-app`'s image pull hangs in `RESOLVING_TAG` because its manifest fetch from the broker's docker.io registry mirror at `http://192.168.170.2:5000` times out — live `app-info` for this app shows the identical error repeating every retry cycle: `error getting manifest: Get "https://192.168.170.2:5000/v2/": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live right now: a `curl` to that same URL from inside the EVE device itself times out after 8s (`http_code=000`), while the identical request issued directly from the SDN VM's own stack succeeds instantly (`200`, 2.5ms) — confirming the mirror is up and only forwarded/NAT'd traffic from the device is affected, exactly as previously diagnosed. (The intermittent "No IP management port addresses with cost <= 0" error alternating in the log is a secondary, transient downloader-side symptom of the same stuck resolution, not a separate cause.) The broker host is healthy (13% CPU, 75% RAM, no swap), ruling out resource contention.

This is not a previously-known/recurring issue in the ledger — it's new to this run, first surfacing with `TestProfile` and now recurring within the same run with `TestRadioSilence`, pointing to a run-wide SDN/broker-side registry-mirror NAT problem rather than anything in the EVE/pillar code under test.
#### TestAppLocalInfo

##### Failure

```
timed out after 30m0.000529945s (excluding download) waiting for app "56092e8a-9d6b-43af-9304-3341afcc6a68" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (12% CPU, 73% memory assigned, no swap), consistent with prior investigations ruling out general resource contention.

###### Root cause

This is the same root cause as the two earlier failures already recorded in `live-investigation.md` for this same run (`TestProfile` and `TestRadioSilence`): `lps-app` is stuck in `RESOLVING_TAG` because its manifest fetch from the broker's docker.io registry mirror (`http://192.168.170.2:5000`) times out — `app-info` shows the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error repeating every retry cycle. I reproduced it live just now: a `curl` to that URL from inside the EVE device times out after 8s (`http_code=000`), while the identical request from the SDN VM's own stack succeeds instantly (`200`, 4.5ms) — the same forwarded/NAT'd-traffic-only asymmetry documented for the earlier two failures. The broker host (`pve-kratos`) is healthy (12% CPU, 73% RAM assigned, no swap), ruling out resource contention. This exact registry-mirror-NAT pattern isn't in the historical ledger, so it's not a previously known/recurring issue across nightly runs — but it is now the third occurrence within this same suite run, strongly indicating a run-wide SDN/broker-side registry-mirror forwarding problem (likely specific to this broker host or its network path) rather than any EVE/pillar code defect.
#### TestDevLocalInfo

##### Failure

```
timed out after 30m0.000737203s (excluding download) waiting for app "8c34a1ec-1a82-40a3-9470-33571c4919a9" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This fully reproduces the same asymmetry documented for the three earlier failures in this run, and the broker host is healthy (9% CPU, 72% RAM, no swap), ruling out host contention.

###### Root cause

This is the identical failure already diagnosed three times earlier in this same suite run (`TestProfile`, `TestRadioSilence`, `TestAppLocalInfo` in `live-investigation.md`): `lps-app` is stuck in `RESOLVING_TAG` because its manifest fetch from the broker's docker.io registry mirror (`http://192.168.170.2:5000`) times out — `app-info` shows the same `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error repeating on every 1-minute retry cycle (16 retries logged over the pause window). I reproduced it live just now: a `curl` to that URL from inside the EVE device times out after 8s (`http_code=000`), while the identical request issued from the SDN VM's own stack succeeds instantly (`200`, 3.8ms) — the same forwarded/NAT'd-traffic-only asymmetry as the prior three occurrences. The broker host (`pve-kratos`) is healthy (9% CPU, 72% RAM, no swap), ruling out resource contention.

This is the fourth occurrence of the exact same root cause within this single suite run, strongly confirming a run-wide (likely broker/SDN-specific) problem forwarding traffic to the shared docker.io registry mirror rather than any EVE/pillar code defect. Per the ledger, this specific registry-mirror-NAT pattern hasn't appeared in prior nightly runs, so it's not a previously known/recurring issue across runs — it's new, but now affecting essentially every `TestLPSSuite` test that needs to pull `lps-app`'s image in this run.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 30m0.000701729s (excluding download) waiting for app "d18360b3-7acd-4b25-b6a8-3f8cb3180702" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence shows a networking failure between the EVE device and the broker-hosted container registry that the test pulls `lfedge/evetest-ubuntu-ctr:1.0` from, not an EVE application-logic bug:

- `evetest eve app-info` shows the app's content tree stuck in `RESOLVING_TAG`, retrying every 60s for 15+ attempts (spanning the full 30‑minute window) with the same error: `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`.
- I reproduced this live: `curl`/`ping` to `192.168.170.2` (the broker's registry, reachable on the SDN's own `192.168.170.0/24` network) **from the EVE device itself times out with 100% loss**, while the exact same request issued directly from the SDN VM (same destination) succeeds instantly and repeatably (5/5 tries, <10ms each).
- A `tcpdump` on the SDN confirms the device's SYN is correctly NAT'd and transmitted out `eth1` as `192.168.170.5→192.168.170.2:5000` (ARP for `.2` is resolved/`REACHABLE`), but no SYN-ACK or any reply ever returns — this is a one-sided packet-loss problem specific to the forwarded/NAT'd path from the device's network, not a DNS, firewall-rule, or conntrack-table issue on the SDN itself (iptables rules are all ACCEPT, conntrack table is at 65/65536).
- `evetest broker status` shows the shared Proxmox host `pve-kratos` at 59/64 VMs running (75% of host RAM assigned, load 9.4/96 CPUs) — not obviously overloaded, so this doesn't look like host CPU/memory starvation; the symptom instead points to the broker's virtual network/registry path silently dropping forwarded traffic.

This is a different failure mode than the two `TestUpgradeSuite`/`TestEVEUpgradeKVMtoKVM` entries in the ledger (2026-12-01), which were both `no space left on device` during image build/pull on the broker before any device existed — unrelated to this run's symptom. I found no prior ledger entry matching this specific "registry unreachable via forwarded/NAT path" pattern, so this appears to be a new (first-seen) failure mode, likely an environment/broker-network issue rather than a code regression.
#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 30m0.000257685s (excluding download) waiting for app "0c0d52bc-1e5f-444b-baf5-e3299c43cc72" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Live-reproduced: connecting from the device itself to `192.168.170.2:5000` times out (000, 5s), while the identical request from the SDN VM succeeds instantly (200, 4.7ms) — exactly the same one-sided NAT/forwarded-path packet loss documented in this run's earlier `TestEVEUpgradeKVMtoKVM` failure. The broker host (`pve-kratos`, 74% RAM assigned, load 16/96, no swap) doesn't look overloaded, consistent with the earlier finding that this is a broker network/registry-forwarding issue rather than host resource starvation.

###### Root cause

This failure shares the same root cause as the earlier `TestEVEUpgradeKVMtoKVM` failure in this same run: the device cannot reach the broker's container registry at `192.168.170.2:5000` over the SDN's forwarded/NAT'd path (`dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`), stuck in `RESOLVING_TAG` for the full 30-minute window across 15+ retries. I reproduced this live right now: a curl from the EVE device to the registry times out completely (000, 5s), while the identical curl issued from the SDN VM itself succeeds instantly (200, 4.7ms) — confirming the registry is healthy and reachable from the SDN, but traffic forwarded from the device's network silently never gets a reply. The broker host `pve-kratos` is at 74% RAM assigned to VMs with load 16/96 CPUs and no swap in use, so this doesn't look like host resource starvation. This exact "registry unreachable via forwarded/NAT path" symptom is not in the ledger's prior entries (those were a different `RESOLVING_TAG`/datastore-pubsub race and earlier `no space left on device` issues), so combined with the matching failure earlier in this same run, this looks like a broker/SDN networking issue affecting this specific run rather than a previously known recurring issue.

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
