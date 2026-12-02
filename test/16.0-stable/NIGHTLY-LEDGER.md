# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2026-12-02 -- 0.0.0-16.0-stable-e2e8fca2 (run #89)](https://github.com/lf-edge/eve/actions/runs/46799267187)

[Full report](https://lf-edge.github.io/eve/test/16.0-stable/runs/89/)

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"13e44938-6c15-4176-a576-da666a64e2b3"  appVersion:"1"  AppName:"bad-image-app"  appErr:{description:"Found error in content tree bad-image-app-image attached to volume bad-image-app-root: \nSyncer Download Status of image name: library/nginx:stable, location:  - error error getting manifest: Get \"https://192.168.170.2:5000/v2/\": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout; Get \"http://192.168.170.2:5000/v2/\": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout"  timestamp:{seconds:1796181222  nanos:906723778}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_VOLUME  entity_id:"7045577b-0063-4281-941b-32c5d63d13e9"}  retry_condition:"Will retry in 1m0s; have retried 2 times"}  state:RESOLVING_TAG  volumeRefs:"7045577b-0063-4281-941b-32c5d63d13e9"
```

##### Claude's conclusion

Root cause: this is an environment/network-forwarding problem, not an EVE or test-logic bug. After the purge+image-fix step, `bad-image-app`'s new ContentTree correctly retried resolving `library/nginx:stable` against the broker's docker.io pull-through mirror at `192.168.170.2:5000`, but every attempt hit `i/o timeout`. Live checks confirm the mirror host itself is fine and reachable — `evetest sdn ssh` pings and `nc`'s `192.168.170.2:5000` successfully every time (0% loss, port open) — but the exact same destination is **100% unreachable from the EVE device** (`evetest eve ssh ping/nc` → 100% packet loss / timeout, reproduced 5/5 times). A live tcpdump on the SDN's uplink (`eth1`) shows the device's SYN/ICMP packets are correctly NAT'd (src rewritten `172.20.20.123`→`192.168.170.10`) and sent out, but no reply ever comes back on that interface for forwarded traffic, while traffic the SDN VM itself originates from the same IP gets instant replies — i.e. the forwarding/NAT path from the guest device to the broker's shared registry-mirror network is broken for this session, even though the SDN uplink's own direct connectivity is healthy. This is a distinct signature from anything in `live-ledger.md` (which has recorded registry-mirror flakes before — a TCP black-hole on 2026-11-23/26/27 and a broken manifest store on 2026-11-23 — but never a case where the SDN-direct path works while the device-forwarded path is completely dead), so this is a new failure mode, not a previously known/recurring one. The broker host itself looks healthy (13% CPU, 78% memory assigned, no swap pressure), so host overcommit is not implicated here.
#### TestAppInstanceMetadata

##### Failure

```
timed out after 10m0.002316166s (excluding download) waiting for app "0bbb2859-51c2-42fc-b0e9-a4491333896a" (metadata-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This failure shares the exact same root cause as the `TestPurgeNeverActivatedApp` failure already investigated earlier in this run. Both apps (`metadata-app` here, `bad-image-app` there) got stuck in `RESOLVING_TAG` with the identical error: `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` against the broker's registry-mirror at `192.168.170.2:5000`.

Live checks right now reproduce the same asymmetry documented in the prior investigation: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out (device→mirror forwarded path is dead), while `evetest sdn ssh "nc -vz 192.168.170.2 5000"` connects instantly (the SDN's own direct path to the mirror is healthy). `evetest eve app-info metadata-app` shows the app still retrying every 60s with the identical timeout, confirming this is an ongoing, persistent forwarding break for this specific client session (`dc3e8d30`), not a transient blip. `evetest broker status` shows the Proxmox host healthy (33% CPU, 74% memory assigned, no swap), ruling out host overcommit as the cause.

This is a recurrence of the same new failure mode identified in `live-investigation.md` for this run (NAT/forwarding from the guest device to the broker's shared registry-mirror network broken for this session, while the SDN uplink itself is fine) — not a previously-known/recurring issue per `live-ledger.md` (which has seen registry-mirror TCP black-holes before, but never this specific device-forwarded-vs-SDN-direct asymmetry).
#### TestAppUserData

##### Failure

```
timed out after 10m0.000360005s (excluding download) waiting for app "b8fb910e-797e-4ab5-b1ec-ba67e8f592e3" (userdata-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This is this run's own confirmed signature already — no need to dig further back since `live-investigation.md` already concluded this specific device-forwarded-vs-SDN-direct asymmetry is new (distinct from the ledger's known TCP black-hole / host-overcommit flakes). I have enough to answer.

###### Root cause

`userdata-app` is stuck in `RESOLVING_TAG` with the identical error seen twice already in this run: `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` while resolving its image against the broker's registry mirror. Live checks on this same client session (`dc3e8d30`) reproduce the exact asymmetry documented earlier: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while `evetest sdn ssh` to the same destination connects instantly — the forwarding/NAT path from the guest device to the shared registry-mirror network is broken for this session, even though the SDN's own direct path and the broker host (20% CPU, no swap) are healthy. This is the same root cause as the `TestPurgeNeverActivatedApp` and `TestAppInstanceMetadata` failures already investigated earlier in this run (all three hang on this identical NAT/forwarding break for client session `dc3e8d30`), not three independent bugs. Per `live-investigation.md`, this specific device-forwarded-vs-SDN-direct asymmetry is a new failure signature this run — distinct from the known/recurring TCP black-hole flake (`tx_queue=0x10F`, ~10-11 retransmits on ESTABLISHED connections) last seen 2026-11-23/26/27, and from the host-overcommit-induced jitter pattern seen on other nights — so it is not a previously-known/recurring issue per the ledger.
#### TestAppUserDataEscapedQuotes

##### Failure

```
timed out after 10m0.001143811s (excluding download) waiting for app "c6075096-dc64-461e-b51d-b08ba6d6037d" (escaped-quotes-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This matches the same persistent signature already identified three times in this run. No need to dig further.

**Root cause:** `escaped-quotes-app` hangs in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error resolving its image against the broker's registry mirror. Live checks reproduce the exact same asymmetry documented earlier in this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while `evetest sdn ssh` to the same destination connects instantly — the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is broken for this client session. This is the same root cause as `TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, and `TestAppUserData`, already investigated earlier in this run — all four failures share this one underlying session-level forwarding break, not independent bugs. Per `live-investigation.md`, this specific device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so this is not a previously-known/recurring issue per the ledger.
#### TestAppUserDataRuncmdExpansion

##### Failure

```
timed out after 10m0.000289345s (excluding download) waiting for app "d62f2a42-3ea5-4ee7-96d6-9c087ce4b04d" (runcmd-expansion-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirms this is still client session `dc3e8d30`, the same one as all four prior failures in this run. Broker host is healthy (11% CPU, 76% memory assigned, no swap), ruling out host overcommit.

**Root cause:** `runcmd-expansion-app` is stuck in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error resolving its image against the broker's registry mirror. Live checks just now reproduce the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while `evetest sdn ssh` to the same destination connects instantly — the forwarding/NAT path from the guest device to the broker's shared registry-mirror network remains broken for client session `dc3e8d30`. This is the same root cause as `TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, and `TestAppUserDataEscapedQuotes`, already investigated earlier in this same run — all five failures share this one underlying session-level forwarding break, not independent bugs. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestAppUserDataRuncmdSpaces

##### Failure

```
timed out after 10m0.000228539s (excluding download) waiting for app "ad6b689a-2529-44ef-ab0a-c1faa22fe687" (runcmd-spaces-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: this is client session `dc3e8d30` — the same session as all five prior failures in this run. Host (`pve-kratos`) shows 9% CPU and no swap, so overcommit is ruled out as a contributing factor.

**Root cause:** `runcmd-spaces-app` hangs in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error seen in every prior failure this run while resolving its image against the broker's registry mirror. Live checks just now reproduce the exact same asymmetry: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network remains broken for this client session (`dc3e8d30`). This is the same root cause as the five prior failures already investigated in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`) — all six share this one session-level forwarding break, not independent bugs. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole (`tx_queue=0x10F` signature, last seen 2026-11-23/26/27) and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestAppLogs

##### Failure

```
timed out after 10m0.001757021s (excluding download) waiting for app "2a35007f-c4d0-4952-980f-868e8ac094fe" (logger-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: identical signature live.

**Root cause:** `logger-app` is stuck in `RESOLVING_TAG` with the same `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error while resolving `lfedge/evetest-logger-ctr:1.0` against the broker's registry mirror. Live checks just now reproduce the identical asymmetry seen throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while `evetest sdn ssh` to the same destination connects instantly. This is the same root cause as the six prior failures already investigated in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`) — all seven share this one session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not independent bugs. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestAppRestart

##### Failure

```
timed out after 5m0.000383209s (excluding download) waiting for app "80c4bda1-7092-478c-9beb-54f38ee6127e" (restarted-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed same client session `dc3e8d30`, broker host healthy. This is the eighth consecutive failure in this run with the identical signature.

**Root cause:** `restarted-app` is stuck in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error seen in every prior failure this run while resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. Live checks just now reproduce the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while `evetest sdn ssh` to the same destination connects instantly, and `evetest broker status` confirms this is still client session `dc3e8d30` with a healthy host (8% CPU, no swap). This is the same root cause as the seven prior failures already investigated earlier in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`) — all eight share this one session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not independent bugs. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole (last seen 2026-11-23/26/27) and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestAppTeardownWithRemovedAdapter

##### Failure

```
timed out after 10m0.00066188s (excluding download) waiting for app "e82184c1-b79d-48d8-949f-727b591665ea" (app-with-adapter) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: same client session `dc3e8d30` as all eight prior failures, identical device-vs-SDN asymmetry reproduced again, and broker host healthy (10% CPU, no swap).

**Root cause:** This is the ninth consecutive failure in this run with the identical signature already documented in `live-investigation.md`. `app-with-adapter` is stuck in `RESOLVING_TAG` with the same `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. Live checks just now reproduce the exact same asymmetry: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`, with `evetest broker status` showing the host healthy (10% CPU, no swap). This shares the exact same root cause as all eight prior failures already investigated in this run — one session-level NAT/forwarding break, not independent bugs. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so this is not a previously-known/recurring issue per the ledger.
#### TestHaltAfterImmediateDeactivate

##### Failure

```
timed out after 5m0.000726421s (excluding download) waiting for app "2b872e7c-1e4b-42cb-a289-def58482be66" (halted-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This is the tenth consecutive failure in this run reproducing the exact same signature already documented in `live-investigation.md`.

**Root cause:** `halted-app` is stuck in `RESOLVING_TAG`, retrying with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error while resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. A live check just now reproduces the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`. This is the same root cause as all nine prior failures already investigated earlier in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`) — one session-level NAT/forwarding break, not an independent bug. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestHaltUnresponsiveGuest

##### Failure

```
app "a8484c7c-0174-48c1-b3c4-e0607b358bd6" (unresponsive-app) on device "edge-dev" download stalled at 0% for more than 5m0s
```

##### Claude's conclusion

No prior ledger match for this exact failure. I have enough evidence now.

###### Root cause

`unresponsive-app` (the only app in this test that downloads a real external image, Alpine's cloud qcow2 from `dl-cdn.alpinelinux.org`, rather than from the broker's local registry mirror) never gets past a DNS lookup: `evetest eve app-info` shows repeated `dial tcp: lookup dl-cdn.alpinelinux.org on 10.16.16.25:53: i/o timeout`. Live checks confirm the device correctly reaches its DNS server (SDN's `endpoint-dns-server` netns at `10.16.16.25`, TCP port 53 open, ICMP fine), and that server's own dnsmasq log shows it *forwarding* the query upstream to `8.8.8.8`/`1.1.1.1` every ~5s with no reply ever recorded. Pinging `8.8.8.8` directly from the SDN VM itself (both from its main netns and from inside the DNS-server netns) shows 100% packet loss — i.e. the SDN VM/broker has no working internet egress right now, so no external DNS server can ever answer, independent of EVE or the device.

This is a different failure signature from the ten other failures already logged in this run's `live-investigation.md` (all of which were a NAT/forwarding break between the device and the broker's *local* registry mirror at `192.168.170.2:5000`, with the SDN's own direct path to that mirror working fine) — here the SDN itself has no path to the public internet at all, a broader/different connectivity gap, not the same session-level forwarding asymmetry. It also doesn't match any entry in `live-ledger.md`, so this is not a previously-known/recurring issue — it's new for this run.
#### TestWorkerPoolSaturation

##### Failure

```
timed out after 15m0.001043731s (excluding download) waiting for app "8b5f4e36-172f-4710-b08d-a1e7e87cab37" (pool-app-0) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed — identical asymmetry, same client session `dc3e8d30`, broker host healthy (16% CPU, no swap). This is the eleventh consecutive failure in this run with the exact same signature.

**Root cause:** `pool-app-0` is stuck in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. A live check just now reproduces the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device (`Operation timed out`), while the identical check via `evetest sdn ssh` connects instantly (`192.168.170.2 (192.168.170.2:5000) open`) — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`. `evetest broker status` shows the host (`pve-kratos`) healthy (16% CPU, no swap used), ruling out host overcommit. This is the same root cause as all ten prior failures already investigated in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`, `TestHaltAfterImmediateDeactivate`) — one session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not an independent bug. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole and host-overcommit flakes, so it is not a previously-known/recurring issue per the ledger.
#### TestVMAppPurgeAfterPowerCycle

##### Failure

```
timed out after 10m0.000116184s (excluding download) waiting for app "374672cf-89ba-4bc0-8aa9-365162e49c23" (purge-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: this is the twelfth consecutive failure in this run with the identical signature.

**Root cause:** `purge-app` is stuck in `RESOLVING_TAG`, retrying every ~60s (now at attempt 5+) with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error while resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. A live check just now reproduces the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`. `evetest broker status` shows the host (`pve-kratos`) at a healthy 19% CPU and 0 swap, ruling out host overcommit. This shares the exact same root cause as all eleven prior failures already investigated in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`, `TestHaltAfterImmediateDeactivate`, `TestWorkerPoolSaturation`) — one session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not an independent bug. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, distinct from the ledger's previously-known registry-mirror TCP black-hole (last seen 2026-11-23/26/27) and host-overcommit flakes, so this is not a previously-known/recurring issue per the ledger.
#### TestLotsOfApps

##### Failure

```
timed out after 15m0.001141962s (excluding download) waiting for app "4ca4f39e-e1a7-4796-934b-df519cba42fa" (restarted-app-0) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: same client session `dc3e8d30`, same broker, identical asymmetry (device-side `nc` to the mirror times out, SDN-side connects instantly), and the broker host (`pve-kratos`) is healthy (12% CPU, no swap), ruling out overcommit.

###### Root cause

`restarted-app-0` is stuck in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error seen in every prior failure this run while resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. A live check just now reproduces the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`. `evetest broker status` shows the host (`pve-kratos`) healthy (12% CPU, no swap), ruling out overcommit.

This shares the exact same root cause as all twelve prior failures already investigated in this run (`TestPurgeNeverActivatedApp` through `TestVMAppPurgeAfterPowerCycle`) — one persistent session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not an independent bug. This is not a previously-known/recurring issue per `live-ledger.md`: the ledger has recorded registry-mirror TCP black-holes and manifest-store issues before (2026-11-23/26/27), but never this specific device-forwarded-vs-SDN-direct asymmetry, which `live-investigation.md` already identified as a new failure signature for this run.
#### TestVGAPassthroughNoHostAccess

##### Failure

```
timed out after 5m0.002038249s (excluding download) waiting for app "c152c89f-8d39-4db5-8ad1-b90133ad9a1e" (vga-passthrough-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `vga-passthrough-app` is stuck in `RESOLVING_TAG` with the identical `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` error while resolving `lfedge/evetest-ubuntu-ctr:1.0` against the broker's registry mirror. A live check just now reproduces the exact same asymmetry documented throughout this run: `evetest eve ssh "nc -vz 192.168.170.2 5000"` times out from the device, while the identical check via `evetest sdn ssh` connects instantly — confirming the NAT/forwarding path from the guest device to the broker's shared registry-mirror network is still broken for client session `dc3e8d30`. `evetest broker status` shows the host (`pve-kratos`) at 9% CPU and no swap used, ruling out host overcommit. This shares the exact same root cause as all thirteen prior failures already investigated in this run (`TestPurgeNeverActivatedApp` through `TestLotsOfApps`) — one persistent session-level NAT/forwarding break between the guest device and the broker's shared registry-mirror network, not an independent bug. Per `live-investigation.md`, this device-forwarded-vs-SDN-direct asymmetry is a new failure signature for this run, and it is not a previously-known/recurring issue per `live-ledger.md` (which has recorded registry-mirror TCP black-holes and manifest-store issues before, but never this specific asymmetry).

### TestDatastoreSuite: failure analysis

#### TestLocalDatastore

##### Failure

```
timed out after 10m0.000687803s (excluding download) waiting for app "a7cd4954-833d-45f0-8351-d21c3e1f0aab" (local-datastore-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

No matches — this exact signature is new to the ledger.

**Root cause:** The app never got past `RESOLVING_TAG` because the device genuinely cannot reach the local registry at `192.168.170.2:5000` — this is a full connectivity loss, not a single stuck connection. Live from `edge-dev`: `ping`/`nc` to `192.168.170.2` both return 100% loss / "Operation timed out," confirmed repeatedly across the whole 10-minute window (device logs show 5 retries over ~10 min, all with the identical `dial tcp ... i/o timeout` error). `traceroute` from the device shows the packet traverses the SDN cleanly (172.20.20.1 → 240.0.0.2 → 192.168.170.1, the SDN's own uplink gateway) and then gets no response at all beyond that point. Yet pinging and `nc`-ing `192.168.170.2:5000` directly from the SDN VM itself (both its main namespace and the `network-network0` namespace that `edge-dev`'s traffic is NAT'd through) succeeds instantly with 0% loss. So the registry service itself is up and the SDN's own forwarding/firewall config (FORWARD/NAT rules all look correct, no drops) isn't the blocker — the packets specifically from the NAT'd/masqueraded device traffic are being dropped somewhere beyond the SDN's uplink onto the broker host's own network, while traffic sourced directly from the SDN VM on the same subnet goes through fine. `evetest broker status` shows the host (`pve-kratos`) is not under heavy load (9% CPU, no swap, 74% memory assigned), so this doesn't look like host resource contention — it points instead to an asymmetric-routing/firewall anomaly on the broker's own network path for this specific SDN session's forwarded traffic, external to both EVE/pillar and the SDN's internal config.

This is a different, more severe signature than the earlier `RESOLVING_TAG`/registry entries in the ledger (those showed TCP connections stuck `ESTABLISHED` with retransmits — a black-holed-but-connected flow against the *tunnel-based* test registry at `244.244.244.244`); this one shows connections never even completing their handshake (`i/o timeout`) against a different, host-local registry address (`192.168.170.2:5000`) that other datastore tests in this very run don't use (`TestContainerRegistry`, which passed moments earlier at 03:12, uses `244.244.244.244:80` instead). No prior ledger entry mentions this test, this address, or this failure mode, so this is a new failure, and it doesn't share a root cause with the previously logged registry black-hole flakes.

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

Broker host is healthy (2% CPU, 41% memory assigned, no swap pressure) — environment contention isn't the cause here.

**Root cause:** This is a test synchronization bug, not an EVE product defect. Live `evetest eve app-info` for `mgmt-gw-app` shows the exact sequence: vif0 got its static IPv4 (`10.60.10.150`) immediately, then one update later vif1 reported only its IPv6 link-local address (`fe80::16:3eff:fe02:1`, derived from its MAC `02:16:3e:02:00:01`) with no IPv4 yet — and the very next update, moments later, shows vif1 finally getting its real static IP `10.60.20.150` alongside the link-local address. The test's `Eventually` predicate at `routing_test.go:1634-1638` only checks `len(vif.IPAddrs) != 0` for each of the two VIFs, so it incorrectly matched on that transient update where vif1 had only the IPv6 link-local address, causing the subsequent hard assertion (`Network[1].IPAddrs` should contain `10.60.20.150`) at line 1644 to fail against stale `appInfo`. The correct IP arrived in the very next pubsub update, so the device/network stack itself behaved correctly — the predicate should check for the expected IPv4 address rather than just non-empty `IPAddrs`.

This exact signature (`fe80::...` not matching an expected IPv4) does not appear anywhere in `live-ledger.md`, so this is a new failure, not a previously known/recurring issue. It also doesn't share a root cause with any other failure in this run — the `TestIntermittentConnectivity`/orphaned-SDN-VM cascade recorded in the ledger is from a much older run (2026-11-23) and unrelated here.

### TestHardwareSuite: failure analysis

#### TestUSBFlashDriveHotplug

##### Failure

```
timed out after 10m0.000296432s (excluding download) waiting for app "ac2ab9ae-9022-4dba-b84e-4d6b9383fdee" (usb-flash) on device "hardware-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live inspection shows this is a registry-connectivity failure on the device, not an app/pillar issue. `evetest eve app-info` shows `usb-flash`'s content tree permanently stuck in `RESOLVING_TAG` because every manifest-fetch attempt against the test registry `192.168.170.2:5000` fails with `dial tcp 172.20.20.22:0->192.168.170.2:5000: i/o timeout`, retried every ~1 minute (0 through 5+ retries) for the full 10-minute window. Packet capture on the SDN confirms the device's SYNs do leave the device, get correctly NAT'd to the SDN's `192.168.170.7`, and reach `eth1` toward the registry — but no SYN-ACK ever comes back (5 retransmits, 5s timeout). Yet a connection sourced directly from the SDN VM's own IP to the same registry+port completes instantly (TCP connects in ~5-7ms). So the registry is up and reachable in general, but specifically unreachable via this session's forwarded/masqueraded path — a broker-side/network-path issue beyond the SDN VM, not a routing or NAT misconfiguration inside the SDN (conntrack shows correct SNAT state entries, TTL is a normal 62, IP forwarding/MASQUERADE rules are all in place).

This does not match the host-overcommit explanation seen in several other ledger entries — `evetest broker status` shows the Proxmox host at only 76% RAM assigned and load 12 on 96 CPUs, well within normal range. It also does not share a root cause with the recurring "TCP black-hole" signature logged for `TestSwitchNIDeletedWithAppsAttached`/`TestFlowLog` (2026-11-23, 2026-11-26, 2026-11-27) — those showed connections reaching **ESTABLISHED** with stuck unacked data; here the handshake never completes at all. A grep of `live-ledger.md` for `dial tcp`/`i/o timeout` found no prior occurrences, so this is a new failure signature, not a previously known/recurring one. No other failure occurred earlier in this run to share a cause with (this is the suite's only test). I can't inspect the registry/broker-host network beyond the SDN VM, so the exact trigger of the dropped return traffic (registry-side filtering, a transient switch/overlay glitch, or contention from the 9 concurrently-running evetest sessions sharing that same registry/subnet) can't be confirmed further from here.

### TestSecuritySuite: failure analysis

#### TestVCom

##### Failure

```
app "c133801b-9d18-4c19-a766-bbd158600db9" (vcom-test-vm) on device "edge-dev" download stalled at 0% for more than 5m0s
```

##### Claude's conclusion

###### Root cause

The `vcom-test-vm` app never got past `DOWNLOAD_STARTED (0%)` because its image (`generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2` from `dl-cdn.alpinelinux.org`) couldn't be resolved: pillar's logs show repeated `dial tcp: lookup dl-cdn.alpinelinux.org on 10.16.16.25:53: ... i/o timeout` (attempts 0–6) starting right after download began at 03:09:23 and continuing until the test gave up at 03:14:23.

Live inspection confirms this is still happening and traced it to the SDN emulator's DNS endpoint, not EVE/pillar: `10.16.16.25` (the emulated `dns-server` namespace that EVE is configured to use) answers ICMP pings fine, but DNS queries through it time out. Digging into the SDN VM itself: its `endpoint-dns-server` network namespace (which forwards to the configured upstream resolvers `8.8.8.8`/`1.1.1.1`) has **100% packet loss to `8.8.8.8`**, and the same 100% loss exists even from the SDN VM's own main namespace (default route via `eth1`→`192.168.170.1`) — i.e. the SDN VM currently has no working egress to the public internet at all, so its emulated DNS server can never reach upstream resolvers to answer the EVE device's query. Interestingly, the SDN VM's *own* resolver (`192.168.170.1`, the Proxmox host's local DNS) answers `dl-cdn.alpinelinux.org` instantly — so only outbound internet connectivity from the SDN VM is broken, not local/host-level DNS.

The broker host (`pve-kratos`) itself looks healthy (13% CPU, 78% RAM assigned, no swap use), ruling out host overcommit as a contributing factor this time — this looks like an infrastructure/network-egress problem specific to this SDN VM instance (or its host's network path to the internet), not EVE/pillar code and not host resource contention. I found no prior ledger entry for this test (`TestVCom`) or for this DNS/egress-timeout signature (checked for `dl-cdn`, `8.8.8.8`, `download stalled`, `dns-server`), so this is a new failure signature, not a previously known/recurring one. It also does not share a root cause with any other failure in this run (this is the only failure present in `gotest.json`).
#### TestVComContainer

##### Failure

```
timed out after 10m0.001157365s (excluding download) waiting for app "2768fe47-b084-4dbc-89f8-07303914504b" (vcom-test-ctr) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

I have enough live evidence now to write up the finding.

###### Root cause

The container app `vcom-test-ctr` is stuck in `RESOLVING_TAG` because its OCI tag resolve against the shared test registry (`192.168.170.2:5000`) cannot complete a TCP connection at all. The device's own error log confirms this: `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` on both HTTP and HTTPS attempts, retried every ~1 minute (0 through 5+ retries observed) for the full 10-minute window with no success. Live diagnostics confirm this is still ongoing right now and is a real network-reachability problem, not a stalled/black-holed connection: `curl` to the registry from the device times out, `ping` from the device to `192.168.170.2` is 100% packet loss, and a traceroute shows the request reaching as far as the SDN's upstream gateway (`192.168.170.1`, hop 3) with no reply from the registry itself beyond that. Crucially, the device *can* reach other hosts through the identical SDN NAT path (`172.20.20.1`, `192.168.170.11`, `192.168.170.1` all ping fine), and the SDN VM itself can ping `192.168.170.2` directly and instantly (0 hops) — so this isn't a general SDN/NAT breakdown, it's specifically forwarded/NAT'd traffic from the device failing to reach that one registry host.

This does **not** share the same root cause as the earlier `TestVCom` failure already investigated in this run: that one was a total loss of the SDN VM's own internet egress (even locally-sourced traffic to `8.8.8.8`/`1.1.1.1` failed), whereas here the SDN VM reaches the local registry host fine on its own — only the device's forwarded path to that specific host is broken. This does, however, match the broader "registry at 192.168.170.2:5000 unreachable → apps stuck in `RESOLVING_TAG`" failure category the ledger has recorded as recurring since **2026-11-23** (also seen 2026-11-24, 2026-11-26) in `TestSwitchNIDeletedWithAppsAttached`, `TestFlowLog`, and similar — but all of those prior entries showed a distinctly different signature (TCP connection reaching `ESTABLISHED` and then black-holing mid-stream, with the same `tx_queue=0x10F`/~10-11-retransmit fingerprint), while this failure never gets a TCP handshake at all. So this looks like a variant of the same known registry-connectivity flake class, not an exact repeat of a previously logged signature — and `TestVComContainer` itself has one prior ledger entry (2026-11-24), but for a completely unrelated cause (a silent exit-code-120 from the in-container privilege-drop step), so this is not a repeat of that specific test's known issue either.
#### TestAppVTPM

##### Failure

```
timed out after 10m0.000294897s (excluding download) waiting for app "9817956b-3196-42d9-94cd-06e78d95d2ec" (vtpm-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `vtpm-test-app`'s container image resolve got stuck in `RESOLVING_TAG` because the device couldn't reach the test registry: device logs show `error getting manifest: Get "https://192.168.170.2:5000/v2/": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (both HTTP and HTTPS) starting right after `RESOLVING_TAG` began at 03:40:40 and persisting for the full 10-minute window. Live checks right now confirm this is ongoing and has the exact same signature as the earlier `TestVComContainer` failure already investigated in this run: the device's general SDN connectivity is fine (`192.168.170.1` and `172.20.20.1` ping with 0% loss), but a `curl` from the device to `192.168.170.2:5000` times out (exit 28), while the SDN VM itself reaches `192.168.170.2` instantly with 0% packet loss — i.e. only the device's forwarded/NAT'd path to that one registry host is broken, not the registry or the SDN VM itself. `evetest broker status` shows the host (`pve-kratos`) healthy (22% CPU, 72% RAM assigned, no swap), ruling out host overcommit. This shares the same root cause as the `TestVComContainer` failure already analyzed in this run, and matches the broader "registry at 192.168.170.2:5000 unreachable → apps stuck in `RESOLVING_TAG`" failure class the ledger records as known/recurring since 2026-11-23 (seen again 2026-11-24, 2026-11-26) — though like the `TestVComContainer` case, this instance never completes a TCP handshake at all (vs. the ledger's ESTABLISHED-then-black-holed `tx_queue=0x10F` fingerprint), so it's a variant of the same known registry-connectivity flake class rather than an exact repeat of a previously logged signature.
#### TestControllerSigningCertChange

##### Failure

```
timed out after 10m0.000349012s (excluding download) waiting for app "377022fc-b55f-482a-a456-f377baaba360" (signing-cert-app1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

`signing-cert-app1` is stuck in `RESOLVING_TAG` because its OCI tag resolve against the test registry (`192.168.170.2:5000`) cannot complete a TCP connection at all: pillar's device logs show `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` on both HTTP and HTTPS attempts, retried every ~1 minute (0 through 5+ retries) for the full 10-minute window. Live diagnostics confirm this is still happening right now and is identical to the two earlier failures already investigated in this same run (`TestVComContainer`, `TestAppVTPM`): the device's general SDN connectivity is fine (`192.168.170.1` and `172.20.20.1` ping with 0% loss), but a `curl` from the device to `192.168.170.2:5000` times out, while the SDN VM itself reaches `192.168.170.2:5000` instantly (`200 OK`) — i.e. only the device's forwarded/NAT'd path to that one registry host is broken, not the registry or the SDN VM itself. `evetest broker status` shows the host healthy (15% CPU, 74% RAM assigned, no swap), ruling out host overcommit.

This shares the same root cause as the `TestVComContainer` and `TestAppVTPM` failures earlier in this run — all three are the device-to-registry forwarding breakage, not independent bugs. It also matches the broader "registry at 192.168.170.2:5000 unreachable → apps stuck in `RESOLVING_TAG`" failure class the ledger records as known/recurring since **2026-11-23** (seen again 2026-11-24, 2026-11-26), though those ledger entries show connections reaching `ESTABLISHED` and then black-holing mid-stream (`tx_queue=0x10F`/~10-11 retransmits), whereas this instance (like the other two in this run) never completes a TCP handshake at all — so it's the same known registry-connectivity flake class, but this run's specific variant (no-handshake failure) rather than an exact repeat of the previously logged black-hole signature.
#### TestControllerEncryptCertChange

##### Failure

```
timed out after 10m0.000331578s (excluding download) waiting for app "5d52e16f-aa9e-4fed-9bd1-6979103eac36" (encrypt-cert-app1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This confirms it — identical live signature to the other three.

**Root cause:** `encrypt-cert-app1` is stuck in `RESOLVING_TAG` because its container image resolve against the test registry (`192.168.170.2:5000`) cannot complete a TCP connection: device logs show repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` for both HTTP and HTTPS, retried every ~1 minute for the full 10-minute window. Live checks right now reproduce this exactly: the device's general SDN connectivity is fine (`192.168.170.1` and `172.20.20.1` ping with 0% loss), but `curl` from the device to `192.168.170.2:5000` times out (exit 28), while the SDN VM itself reaches that same registry instantly (`200 OK`) — i.e. only the device's forwarded/NAT'd path to the registry host is broken.

This is the same root cause as the three earlier failures already investigated in this run (`TestVComContainer`, `TestAppVTPM`, `TestControllerSigningCertChange`) — all four share the identical "device can't complete a handshake to the registry's forwarded NAT path" signature. It also matches the broader "registry at 192.168.170.2:5000 unreachable → apps stuck in `RESOLVING_TAG`" class the ledger records as known/recurring since 2026-11-23 (also seen 2026-11-24, 2026-11-26), though as with the other three in this run, this instance never completes a TCP handshake at all, differing from the ledger's previously logged `ESTABLISHED`-then-black-holed (`tx_queue=0x10F`) fingerprint — so it's the same known flake class, just this run's no-handshake variant rather than an exact repeat.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNI

##### Failure

```
timed out after 5m0.000324818s (excluding download) waiting for app "8e244e58-3ea1-4be0-a457-dd9be7294f46" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is well within capacity (13% CPU, 78% RAM assigned, no swap), so broker contention doesn't explain this — the registry black-hole is the cause, confirmed live with packet capture.

###### Root cause

Live packet capture on the SDN router confirms a true network black-hole: the device (`172.20.20.123`) repeatedly sends SYN packets to the registry at `192.168.170.2:5000` and gets **zero** replies (no SYN-ACK, no RST) over many retries, while a `curl` issued directly from the SDN host itself to the same registry succeeds instantly with `200 OK`. `evetest eve app-info` confirms `container-app` has been stuck in `RESOLVING_TAG` the whole 5-minute window with repeated `dial tcp ...: i/o timeout` errors trying to fetch the image manifest for `lfedge/evetest-ubuntu-ctr:1.0`. Routing/NAT/firewall config on the SDN (iptables FORWARD/MASQUERADE chains, netns routes) all look correct, so this is a registry-reachability flake on the path from the device's network namespace, not a config or routing bug, and not caused by broker host contention (host is at only 13% CPU, 78% RAM assigned, no swap in use).

This is the same signature already recorded repeatedly in the ledger for `TestSwitchNetworkInstanceSuite`/`TestFlowLog` tests hitting this same registry (`192.168.170.2:5000`) and getting stuck in `RESOLVING_TAG` — first seen 2026-11-21/22 (`TestFlowLog`) and recurring 2026-11-23, 2026-11-26, and 2026-11-27 (`TestSwitchNIDeletedWithAppsAttached`), each time attributed to a TCP black-hole against this registry with no end-to-end timeout in the OCI resolve path. While today's exact symptom is a pure SYN black-hole (no SYN-ACK at all) rather than the earlier pattern of established-but-stalled connections with retransmits, it's the same underlying registry/network flake against the same host/port, so this is a **known, recurring issue, first logged 2026-11-21/22, recurring again tonight** — not a new product or test-logic bug. No PR diff was provided for this investigation.
#### TestAirGapSwitchNI

##### Failure

```
timed out after 5m0.000761202s (excluding download) waiting for app "10495ab0-9998-44b6-956e-5805b8b0d02f" (app1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed live: `app1`'s content-tree download is stuck because of a registry-reachability black-hole, not a product bug. `evetest eve app-info` shows `app1` permanently stuck in `RESOLVING_TAG` with repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors trying to resolve `lfedge/evetest-ubuntu-ctr:1.0`. Live SSH checks confirm this: a `curl` to `192.168.170.2:5000` from the EVE device itself hangs and has to be killed after 30s, device `/proc/net/tcp` shows three connections to `192.168.170.2:5000` stuck in `SYN_SENT` (state `02`, pure handshake black-hole, no replies at all), while the exact same `curl` issued from the SDN host succeeds instantly (`HTTP 200` in 5ms) — so the registry is up and the SDN routes fine, but SYNs from the device's netns are being silently dropped. `evetest broker status` shows the Proxmox host at only 9% CPU and 74% memory assigned with no swap, ruling out broker/host overcommit as a cause.

This is the same root cause as the earlier `container-app` failure already investigated in this same suite run (recorded in `live-investigation.md`) — identical registry (`192.168.170.2:5000`), identical pure-SYN-black-hole signature confirmed via packet capture there and via `SYN_SENT` TCP state here. It is also the same known, recurring registry-black-hole/`RESOLVING_TAG` issue the ledger has logged repeatedly, first appearing 2026-11-21/22 (`TestFlowLog`) and recurring 2026-11-23, 2026-11-26, and 2026-11-27 — so this is a known, recurring environment/network flake against the test registry, not a new product or test-logic bug.
#### TestSwitchNetInstanceACLs

##### Failure

```
timed out after 5m0.00006151s (excluding download) waiting for app "4f8e2934-a788-4dd3-b72f-00de8782c14e" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is at 32% CPU, 74% memory assigned, no swap — not overcommitted, so this isn't a broker-host resource problem.

###### Root cause

This failure is the same registry black-hole already identified twice in this suite run. Live `app-info` for `acl-app-1` shows it stuck in `RESOLVING_TAG` the whole 5 minutes with repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors trying to fetch the `lfedge/evetest-ubuntu-ctr:1.0` manifest. Reproducing live: a `curl` to `192.168.170.2:5000` from the EVE device itself times out after 5s with zero response, while the identical `curl` from the SDN host gets an instant reply — confirming SYNs from the device's netns to the registry are being silently dropped, exactly the signature recorded for the earlier `container-app` (TestSwitchNI) and `app1` (TestAirGapSwitchNI) failures in `live-investigation.md`. The broker host (`pve-kratos`) is at only 32% CPU and 74% memory assigned with no swap, ruling out host overcommit as a cause.

This is the same root cause as the two earlier failures already investigated in this suite run, and matches the known, recurring registry-reachability/`RESOLVING_TAG` black-hole issue logged in the ledger, first seen 2026-11-21/22 (`TestFlowLog`) and recurring 2026-11-23, 2026-11-26, 2026-11-27, and now three times tonight (2026-12-02) — a persistent, known environment/network flake against the test registry rather than a new product or test-logic bug.
#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.001082052s (excluding download) waiting for app "c1903d88-795b-431e-95d7-4d808964c60a" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: same exact black-hole signature as the earlier three failures in this run — registry reachable and instant `200 OK` from the SDN host, but a `curl` from the EVE device itself to the same `192.168.170.2:5000` times out completely (connection never establishes). Broker host (`pve-kratos`) is healthy (10% CPU, 72% mem assigned, no swap), ruling out host overcommit.

###### Root cause

`acl-app-1` is stuck in `RESOLVING_TAG` the entire 5-minute window with repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors trying to fetch the manifest for `lfedge/evetest-ubuntu-ctr:1.0`. Live reproduction confirms the registry itself is healthy — `curl` from the SDN host gets an instant `200 OK` — but the identical `curl` run from the EVE device times out completely after 8s with no connection established, confirming SYNs from the device's netns to the registry are being silently dropped.

This is the same root cause as all three earlier failures already investigated in this suite run (`TestSwitchNI`/container-app, `TestAirGapSwitchNI`/app1, `TestSwitchNetInstanceACLs`/acl-app-1) — identical registry, identical `RESOLVING_TAG`/black-hole signature, now happening a fourth time tonight. It's also the same known, recurring registry-reachability flake logged in the ledger, first seen 2026-11-21/22 (`TestFlowLog`) and recurring 2026-11-23, 2026-11-26, and 2026-11-27 — so this is a well-established, known environment/network flake against the test registry, not a new product or test-logic bug.
#### TestSwitchNIWithMultiplePorts

##### Failure

```
timed out after 5m0.000332322s (excluding download) waiting for app "a91477be-28bf-44bd-bc74-04c814c7f9aa" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Both connections to `192.168.170.2:5000` are in state `02` (`SYN_SENT`) — a pure handshake black-hole, no SYN-ACK/RST ever received from the device's side. This matches `TestAirGapSwitchNI`'s and `TestSwitchNetInstanceACLs`'s earlier SYN_SENT signature exactly (and the broker host is healthy at 9% CPU, 72% memory assigned, no swap, ruling out host overcommit).

**Root cause:** This is the same registry black-hole already confirmed four times earlier tonight in this same suite run. `container-app` is stuck in `RESOLVING_TAG` with `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors resolving `lfedge/evetest-ubuntu-ctr:1.0`. Live checks confirm it: `/proc/net/tcp` on the device shows its connections to `192.168.170.2:5000` stuck in `SYN_SENT` (state `02`), a `curl` from the device itself times out after 8s with no connection ever established, while the identical `curl` from the SDN host gets an instant `200 OK` — SYNs from the device's netns are being silently dropped even though the registry and SDN routing are healthy. `evetest broker status` shows the host at only 9% CPU and 72% memory assigned with no swap, ruling out broker overcommit.

This is the same root cause shared by all four earlier failures investigated in this suite run (`TestSwitchNI`/container-app, `TestAirGapSwitchNI`/app1, `TestSwitchNetInstanceACLs`/acl-app-1, `TestSwitchNetInstanceACLsWithFlowLog`/acl-app-1), and it's the same known, recurring registry-reachability/`RESOLVING_TAG` black-hole logged in the ledger, first seen 2026-11-21/22 (`TestFlowLog`) and recurring 2026-11-23, 2026-11-26, and 2026-11-27 — so this is a well-established environment/network flake against the test registry, not a new product or test-logic bug (now happening a fifth time tonight).
#### TestAccessVLANs

##### Failure

```
timed out after 5m0.000684123s (excluding download) waiting for app "d244ab95-0b45-4cf7-9983-12cc894f7428" (vlan100-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: identical black-hole signature — `curl` from the EVE device to the registry times out completely after 5s, while the identical `curl` from the SDN host gets an instant `200 OK` in 8ms.

**Root cause:** `vlan100-app` is stuck in `RESOLVING_TAG` with repeated `dial tcp 172.22.12.15:0->192.168.170.2:5000: i/o timeout` errors resolving `lfedge/evetest-ubuntu-ctr:1.0`, and live reproduction confirms the registry/SDN are healthy (`curl` from SDN host: instant `200 OK`) while the same `curl` from the device itself times out completely — SYNs from the device's netns to the registry are being silently dropped, exactly as seen in all five earlier failures investigated in this same suite run (`TestSwitchNI`, `TestAirGapSwitchNI`, `TestSwitchNetInstanceACLs`, `TestSwitchNetInstanceACLsWithFlowLog`, `TestSwitchNIWithMultiplePorts`). The broker host (`pve-kratos`) is healthy (12% CPU, 75% memory assigned, no swap), ruling out host overcommit. This is the same root cause shared by all five prior failures tonight, and it's the same known, recurring registry-reachability/`RESOLVING_TAG` black-hole logged in the ledger, first seen 2026-11-21/22 (`TestFlowLog`) and recurring repeatedly since (2026-11-23, 2026-11-26, 2026-11-27, 2026-11-29, 2026-11-30) — a well-established environment/network flake against the test registry, not a new product or test-logic bug (now a sixth occurrence tonight).
#### TestSwitchNIPortConfigRace

##### Failure

```
timed out after 5m0.000277451s (excluding download) waiting for app "0b36cb04-a027-44a5-a45e-f7fbd873f532" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: identical signature to all six prior failures in this run. `container-app` on `TestSwitchNIPortConfigRace` is stuck in `RESOLVING_TAG` the whole window with `dial tcp 10.53.10.123:0->192.168.170.2:5000: i/o timeout` fetching `lfedge/evetest-ubuntu-ctr:1.0`'s manifest. Live reproduction confirms the same registry black-hole: a `curl` to `192.168.170.2:5000` from the EVE device itself times out completely after 5s, while the identical `curl` from the SDN host gets an instant `200 OK` — SYNs from the device's netns are being silently dropped even though the registry and SDN routing are healthy. The broker host (`pve-kratos`) is healthy (10% CPU, 76% memory assigned, no swap), ruling out host overcommit.

This shares the exact same root cause as all six earlier failures already investigated in this suite run tonight (`TestSwitchNI`, `TestAirGapSwitchNI`, `TestSwitchNetInstanceACLs`, `TestSwitchNetInstanceACLsWithFlowLog`, `TestSwitchNIWithMultiplePorts`, `TestAccessVLANs`), and it matches the known, recurring registry-reachability/`RESOLVING_TAG` black-hole logged in the ledger, first seen 2026-11-21/22 (`TestFlowLog`) and recurring repeatedly since (2026-11-23, 2026-11-26, 2026-11-27, 2026-11-29, 2026-11-30) — a well-established environment/network flake against the test registry, not a new product or test-logic bug (now a seventh occurrence tonight).
#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000582765s (excluding download) waiting for app "54cea32a-b0f5-4c3d-b9e8-b295b3eee431" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed live: two connections from the device to `192.168.170.2:5000` (`02AAA8C0:1388`) are stuck in `st=02` (`SYN_SENT`) — a pure SYN black-hole, no SYN-ACK/RST ever received — while the identical registry request from the SDN host itself returns `HTTP 200` in 4.5ms. `app-1`'s own status confirms it's been retrying `RESOLVING_TAG` for `lfedge/evetest-ubuntu-ctr:1.2` with repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors the whole window. The broker host (`pve-kratos`) is healthy (8% CPU, 76% memory assigned, no swap), ruling out host overcommit.

This is the exact same test (`TestSwitchNIDeletedWithAppsAttached`) and identical registry/`RESOLVING_TAG` black-hole signature already investigated as the very first failure in this same suite run (recorded in `live-investigation.md`), so it shares that root cause directly — not a new, independent bug. It's also a well-established, known recurring issue per the ledger: first logged 2026-11-21/22 (`TestFlowLog`) and recurring repeatedly since (2026-11-23, 2026-11-26, 2026-11-27, 2026-11-29, 2026-11-30), with `TestSwitchNIDeletedWithAppsAttached` specifically affected on 2026-11-26 and 2026-11-27 — so this is a long-standing environment/network flake against the test registry, not a new product or test-logic defect.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.000716372s (excluding download) waiting for app "0fd01cdf-582e-4912-873a-8bce44afa162" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live inspection confirms the app is genuinely stuck, not a reporting glitch: `evetest eve app-info` shows `upgrade-test-app` still in `RESOLVING_TAG` with a repeating error — `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` — retrying every 60s since 03:10:47 with no progress. Tracing it further on the live SDN (`sdn-3ad4e949`), the device's masqueraded SYNs to the registry (`192.168.170.2:5000`) do leave the SDN's `eth1` (confirmed via `tcpdump`, source `192.168.170.8`, retransmitted 7× over 10s with standard backoff) but never get a SYN-ACK back, while a `curl` issued directly from the SDN VM itself to the same registry/port succeeds instantly (200 OK, ~4ms) every time. ARP for the registry resolves fine, conntrack is nowhere near its limit (26/65536 entries), and the broker host (`pve-kratos`) is healthy — 11% CPU, no swap, only 75% of RAM assigned to running VMs — ruling out host overcommit as the cause here (unlike several other ledger entries). This points to the shared registry/network path on the broker's `192.168.170.0/24` side selectively black-holing forwarded (masqueraded) connections while answering locally-originated ones, i.e. an environment/network-fabric issue reaching the shared test registry, not an EVE product defect.

This is thematically the same "registry black hole" issue the ledger has recorded repeatedly (`TestSwitchNIDeletedWithAppsAttached`, first seen 2026-11-23, recurring 2026-11-26/27) and the disk/registry-related `TestUpgradeSuite` timeouts seen 2026-11-22/23/30 — but those were connections that reached `ESTABLISHED` and then stalled mid-transfer; this occurrence is more severe (the TCP handshake itself never completes), so it's a new variant of a known, recurring family of issues rather than an exact repeat. No other test failed earlier in this run to share a cause with.
#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 10m0.001105712s (excluding download) waiting for app "8a169bd4-35f7-49be-91ed-e2cf8a236095" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live inspection shows this is the identical failure mode to the earlier `TestEVEUpgradeKVMtoKVM` failure in this same run, on the exact same SDN/device pair (`sdn-3ad4e949`, `edge-dev`, evetest instance `TestUpgradeSuite`). `evetest eve app-info` shows `upgrade-test-app` stuck in `RESOLVING_TAG` since 03:33:17 with a repeating error — `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` — retrying every ~60s with no progress, same registry/port as before. A fresh `tcpdump` on the SDN's `eth1` confirms the device's masqueraded SYNs to `192.168.170.2:5000` go out and retransmit with standard backoff but never get a SYN-ACK, while a `curl` issued directly from the SDN VM to the same registry succeeds instantly (HTTP 200 in ~4ms). This is the same selective black-holing of forwarded/masqueraded connections to the shared test registry (vs. locally-originated ones succeeding) documented in the prior conclusion for this run.

This clearly shares the same root cause as the earlier `TestEVEUpgradeKVMtoKVM` failure in this run (same SDN instance, same symptom, same registry endpoint) and is the same known/recurring "registry black hole" family of issues recorded in the ledger (first seen 2026-11-22/23, recurring 2026-11-26/27/30), not a new or EVE-product bug.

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
