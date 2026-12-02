# Evetest Nightly Ledger

One section per nightly run with at least one failing suite.

## [2026-12-02 -- 0.0.0-17.0-stable-9e0f84ca (run #88)](https://github.com/lf-edge/eve/actions/runs/46783600493)

[Full report](https://lf-edge.github.io/eve/test/17.0-stable/runs/88/)

### TestAppRoutingSuite: failure analysis

#### TestPropagatedRoutes

##### Failure

```
timed out after 5m0.000634492s (excluding download) waiting for app "59df4434-dd27-4f89-b6fe-05f16de0ddf0" (multi-ni-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live diagnostics show this is a genuine network-reachability failure, not the previously-documented silently-wedged resolver bug. The device's `AppInstanceStatus` for `multi-ni-app` shows the downloader actively logging and retrying (attempts 0, 1, 2…) with explicit errors: `Get "https://192.168.170.2:5000/v2/": dial tcp 172.22.12.15:0->192.168.170.2:5000: i/o timeout` — it never gave up, the registry mirror was simply unreachable for the full 5-minute window. I reproduced this live right now: `curl`/`traceroute` from `edge-dev` to `192.168.170.2:5000` still times out, dying silently after the `192.168.170.1` hop, while the SDN VM itself reaches `192.168.170.2:5000` instantly and gets a healthy `200 OK` — so the registry mirror is up, but the NAT/forwarding path from the device's bridge0 "outside reachability" router through to the broker-host's shared `192.168.170.0/24` mirror network is broken or dropping this session's traffic. This same subnet showed transient instability during setup too (`BROKER ... Failed to connect to SDN gRPC at 192.168.170.6:50121 ... "no route to host"`, which did self-resolve after retries).

This does not match any of the extensively-logged `RESOLVING_TAG` entries in the ledger (those are a silently-wedged downloader goroutine with zero retries/errors logged and a healthy network by investigation time, traced to a missing `context` import in `resolveimg.go`/`syncop.go`) — here the downloader is correctly retrying against a registry mirror path that is actually unreachable. `TestAppRoutingSuite`/`TestPropagatedRoutes` does not appear anywhere in the ledger, so this is a new failure signature, not a recurrence of a tracked issue. Given the broker host (`pve-kratos`) is running 72/79 VMs at 80% of host memory assigned, this looks like shared broker/SDN-host networking contention for the `192.168.170.0/24` registry-mirror network rather than an EVE/pillar code defect.
#### TestLocalNIWithMultiplePorts

##### Failure

```
timed out after 5m0.00032709s (excluding download) waiting for app "a4ff5118-0c25-4c8b-8869-f4a2c8523077" (multi-port-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Same signature as the earlier `TestPropagatedRoutes` failure in this run: the app is stuck in `RESOLVING_TAG` because the downloader can't reach the registry mirror. Live `app-info` shows it actively retrying (attempts 0, 1, 2…) against `https://192.168.170.2:5000/v2/` with `dial tcp 172.22.10.15:0->192.168.170.2:5000: i/o timeout` — never giving up, just unable to connect for the whole 5-minute window. I reproduced this live: `curl` from `edge-dev` to `192.168.170.2:5000` times out after 5s (exit 28), routed via `172.22.10.1`, while the same request from the SDN VM itself returns an instant `200 OK` — so the mirror is healthy, but the NAT/forwarding path from the device through the SDN to the broker-host's shared `192.168.170.0/24` mirror network is broken for this session.

This is the identical root cause already identified for `TestPropagatedRoutes` earlier in this same run (`live-investigation.md`) — same mirror IP, same timeout pattern, same "SDN reaches it, device doesn't" asymmetry — so it's a shared-cause failure, not independent. It is also not a match for the ledger's previously-tracked `RESOLVING_TAG`/missing-`context`-import bug (that one shows zero retries/errors and a healthy network; here the downloader is correctly retrying against a path that's actually unreachable), and neither this test nor this exact signature appears in the ledger, so it's new, not a known recurring issue. Broker status shows 69/74 VMs running at 79% of host memory on `pve-kratos` — heavy load, consistent with shared-network contention on the mirror subnet, though not an outright overcommit.
#### TestApplicationGateway

##### Failure

```
timed out after 5m0.000917533s (excluding download) waiting for app "1faccea7-b44d-470c-9d85-9f56c8926624" (app-gw) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

**Root cause:** `app-gw` is stuck in `RESOLVING_TAG` because the device cannot reach the SDN's registry mirror at `192.168.170.2:5000` — `appErr` on the device shows the downloader actively retrying (attempt 0, 1, 2…) with explicit `dial tcp 172.22.12.127:0->192.168.170.2:5000: i/o timeout` errors for both `https` and `http`. I reproduced this live: curling `http://192.168.170.2:5000/v2/` from `edge-dev` times out after 5s with no connection ever established, while the exact same request from the SDN VM itself returns an instant `200 OK` — so the mirror is healthy, but the NAT/forwarding path from the device through to the broker-host's shared `192.168.170.0/24` mirror network is broken for this session.

This is the identical root cause already identified twice earlier in this same run (`TestPropagatedRoutes` and `TestLocalNIWithMultiplePorts` in `live-investigation.md`) — same mirror IP, same "retrying with real timeouts, not silently wedged" signature, same "SDN reaches it, device doesn't" asymmetry — making this the third occurrence of the same shared-network-path failure in this run, not an independent bug. It also does **not** match the ledger's long-tracked `RESOLVING_TAG`/missing-`context`-import wedge bug (that signature shows zero retries/errors and a healthy network; here the downloader is correctly retrying against a path that's genuinely unreachable), and this exact test/signature doesn't appear in the ledger, so it's not a previously-known recurring issue either. Broker status shows `pve-kratos` at 69/75 VMs and 78% of host memory assigned — heavy but not overcommitted — consistent with contention on the shared mirror subnet rather than an outright resource exhaustion.

### TestAppsSuite: failure analysis

#### TestPurgeNeverActivatedApp

##### Failure

```

Timed out after 300.000s.
Expected to satisfy: app reaches RUNNING after purge
AppID:"be09a7ce-8586-4d7f-9d89-6b9f82bc2233"  appVersion:"1"  AppName:"bad-image-app"  appErr:{description:"Found error in content tree bad-image-app-image attached to volume bad-image-app-root: \nSyncer Download Status of image name: library/nginx:stable, location:  - error error getting manifest: Get \"https://192.168.170.2:5000/v2/\": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout; Get \"http://192.168.170.2:5000/v2/\": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout"  timestamp:{seconds:1796174257  nanos:417707506}  severity:SEVERITY_NOTICE  entities:{entity:ENTITY_VOLUME  entity_id:"9e012c33-ff69-4efb-9283-c024dedc120b"}  retry_condition:"Retrying; attempt 2"}  state:RESOLVING_TAG  volumeRefs:"9e012c33-ff69-4efb-9283-c024dedc120b"
```

##### Claude's conclusion

###### Root cause

Live evidence shows this is an **evetest SDN networking problem, not an EVE/pillar bug**. The failing error is a download attempt against the OCI registry-pull-through-mirror address `192.168.170.2:5000` — this is the shared broker-host `docker.io` mirror (`evetest/deploy/proxmox/broker-registry-mirrors.sh`, `localregistry.go`), used by default for any `library/nginx` pull. I confirmed:

- The mirror itself is healthy: a `curl` directly from the SDN VM's own uplink address (`192.168.170.12`) to `http://192.168.170.2:5000/v2/` gets an instant `200 OK`.
- But the EVE device's SYN packets to that same address are never answered — `ping`/`curl` from the device both time out, matching the exact error in `ContentTreeStatus` (`dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, now at "attempt 5" and still retrying).
- Packet tracing inside the SDN VM shows *where* they die: the SYNs do arrive and get correctly routed through the nested `network-network0` network namespace (`net-br-in-zyCDp` → `net-rt-in-zyCDp` → root netns `net-rt-out-yCDp`, confirmed via tcpdump at each hop), but they never reach `eth1` (the uplink NIC) to go out to `192.168.170.2` — despite ARP for `192.168.170.2` being resolved/`REACHABLE`, NAT (`MASQUERADE` on `eth1`) and `FORWARD`/`firewall` chains all having permissive, incrementing-but-unrelated counters. This points to the packets being silently dropped in the root netns forwarding path for this specific device-subnet→mirror flow (the split main/policy-routing-table topology plus strict `rp_filter=1` on `eth1`/`net-rt-out-yCDp` is the most likely mechanism, though I didn't modify any state to confirm it definitively, per the read-only constraint).

This is a new failure signature — the ledger's two prior mentions of `192.168.170.2:5000` (`TestFlowLog`, `TestProfile`) were a wedged-resolver-with-no-context-timeout bug and transient registry `500`s, not a network-layer connect timeout — so this is not the same already-known/recurring issue, and no sibling failure exists elsewhere in this run to correlate with. The broker host itself (`pve-kratos`) is healthy (14% CPU, no swap, 80% mem on running VMs), ruling out host overcommit as seen in some earlier ledger entries.

No PR diff was provided for this investigation, so no relatedness judgment is given.
#### TestAppInstanceMetadata

##### Failure

```
timed out after 10m0.000267922s (excluding download) waiting for app "c37aa376-7ea8-4090-9d47-3ee9a7fdb07f" (metadata-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This exact connect-timeout signature (not the "no `context`" wedge bug) doesn't appear in any prior nightly run — confirming it's new as of tonight, matching this run's earlier `TestPurgeNeverActivatedApp` finding.

###### Root cause

This failure shares the exact same root cause as `TestPurgeNeverActivatedApp`'s earlier failure in this same run: `metadata-app`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (now at "attempt 5," still retrying). I confirmed live that the registry mirror at `192.168.170.2:5000` is healthy — `curl` from the SDN VM gets an instant `HTTP:200` and ping succeeds in <1ms — but `curl` run directly on the device (`edge-dev`) to the same address times out after 5s, reproducing the exact symptom. The broker host (`pve-kratos`) is healthy (14% CPU, no swap, 76% memory committed), ruling out host overcommit.

This is not the previously well-documented "wedged resolver / missing `context` import" RESOLVING_TAG bug seen repeatedly in the ledger (which hangs silently with no error ever recorded) — this one actively records a connect-level `i/o timeout` to the mirror and retries. A search of the full ledger confirms this exact signature (`dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`) has never appeared before tonight, matching the earlier investigation's conclusion that this is a new, SDN-networking-layer routing/forwarding problem specific to this run — most likely the same underlying device→mirror packet-forwarding issue identified for `TestPurgeNeverActivatedApp` (SYNs entering the SDN's nested network namespaces but never reaching the uplink to `192.168.170.2`), now also affecting this test via the same shared registry mirror dependency.
#### TestAppUserData

##### Failure

```
timed out after 10m0.000307986s (excluding download) waiting for app "0aaf8f52-dd8d-4e40-8174-11b7fbddd676" (userdata-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirms the exact same live symptom reproduces right now for this test too: device→mirror connection times out while the SDN VM reaches the mirror instantly. This test isn't mentioned in the ledger before, consistent with it being a new signature tonight rather than a recurring one.

###### Root cause

`userdata-app`'s content tree is stuck in `RESOLVING_TAG` with the error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (now retried 4 times). I reproduced this live: `curl` from the EVE device (`edge-dev`) to `192.168.170.2:5000` times out after 5s, while the same `curl` from the SDN VM returns `http_code=200` in 9ms — the identical pattern already found for this run's earlier `TestPurgeNeverActivatedApp` and `TestAppInstanceMetadata` failures.

This is the same root cause as those two earlier failures in this run: a device→registry-mirror packet-forwarding problem inside the SDN (packets reach the nested network namespaces but never make it out the uplink to `192.168.170.2:5000`), not an EVE/pillar bug. It is not the previously-known "wedged resolver" `RESOLVING_TAG` bug in the ledger, and this exact signature (and `TestAppUserData`/this app) does not appear anywhere in the ledger, so it is not a known/recurring issue — it's new as of tonight's run and is now confirmed to be affecting a third test via the same shared mirror-connectivity failure.
#### TestAppUserDataEscapedQuotes

##### Failure

```
timed out after 10m0.001158228s (excluding download) waiting for app "5dd6e116-06d7-4f8f-8123-12a2f537a994" (escaped-quotes-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This reproduces exactly the same live symptom as the three earlier failures in this run.

Root cause: this is the same device→registry-mirror connectivity failure already identified earlier in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`) — `escaped-quotes-app`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (now "attempt 5", still retrying). I reproduced it live: `curl` from the device `edge-dev` to `192.168.170.2:5000` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 6ms, confirming the mirror is healthy but packets from the device subnet never reach it — the same SDN/network-forwarding problem (packets entering the nested network namespaces but never reaching the uplink to the mirror) diagnosed for the earlier failures. This is a new failure signature as of tonight's run (2026-12-02), not previously seen in the ledger, and is now confirmed affecting a fourth test via the same shared registry-mirror dependency — it is an evetest SDN networking issue, not an EVE/pillar bug.
#### TestAppUserDataRuncmdExpansion

##### Failure

```
timed out after 10m0.000365424s (excluding download) waiting for app "897e9cf9-906c-4668-ac95-dd5ec9d31946" (runcmd-expansion-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (10% CPU, no swap, 75% mem committed), ruling out broker overcommit. Everything matches the prior pattern exactly.

**Root cause:** Same device→registry-mirror connectivity failure already diagnosed four times earlier in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`). `runcmd-expansion-app`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live right now: `curl` from the device `edge-dev` to `192.168.170.2:5000` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 4.6ms — the mirror is healthy but the device can't reach it. The broker host (`pve-kratos`) is healthy (10% CPU, no swap, 75% mem committed), ruling out host overcommit. This is the fifth test in this run hit by the same SDN device→mirror packet-forwarding issue, not an EVE/pillar bug; per the ledger and prior investigations in this run, this exact signature is new as of tonight (2026-12-02), not a previously-known recurring issue.
#### TestAppUserDataRuncmdSpaces

##### Failure

```
timed out after 10m0.000488247s (excluding download) waiting for app "d5c2a248-bc9f-4c5f-a229-1fd96e09415d" (runcmd-spaces-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: same exact live symptom reproduces right now for this sixth test in the run.

**Root cause:** This is the identical device→registry-mirror packet-forwarding failure already diagnosed five times earlier in this same run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`). `runcmd-spaces-app`'s content tree is stuck in `RESOLVING_TAG` with the exact same error (`error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, now on retry attempt 4). I reproduced it live just now: `curl` from the device `edge-dev` to `192.168.170.2:5000/v2/` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 11ms — the mirror is healthy, but the device subnet's packets never make it out to it. The broker host (`pve-kratos`) is at 9% CPU, no swap used, 75% of memory committed to VMs, so host overcommit is not a factor. This is the sixth test in this run hit by the same SDN device→mirror networking fault, not an EVE/pillar bug, and per the ledger this exact connect-timeout signature is new as of tonight (2026-12-02), not a previously-known recurring issue (distinct from the ledger's older "wedged resolver, no `context` import" `RESOLVING_TAG` bug, which hangs silently with no error logged at all).
#### TestAppLogs

##### Failure

```
timed out after 10m0.000354014s (excluding download) waiting for app "70b4bfe5-4b96-45f9-82c9-6144ed154ee4" (logger-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker is healthy (14% CPU, no swap, 73% memory committed) — ruling out host overcommit.

**Root cause:** This `TestAppLogs` failure is the **same root cause** as the six prior failures already investigated in this same run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`). `logger-app`'s content tree is stuck in `RESOLVING_TAG` with the identical error (`error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, now at retry attempt 4). I reproduced it live: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 6.5ms — confirming the registry mirror is healthy but the device subnet's packets never reach it, the same device→mirror SDN packet-forwarding fault diagnosed across this entire run. Per the ledger, this specific connect-timeout signature has never appeared before tonight (2026-12-02), so it is not a previously-known recurring issue — it is distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug, and this is now the **seventh** test in this run hit by the same evetest SDN networking fault, not an EVE/pillar bug.
#### TestAppRestart

##### Failure

```
timed out after 5m0.001098657s (excluding download) waiting for app "8d5d8383-afbb-4b9c-a003-a40aec769311" (restarted-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed live: device-side curl to the mirror times out (`http_code=000`) while the identical request from the SDN VM succeeds instantly (`200` in 7ms) — exactly reproducing the pattern from all seven earlier failures tonight.

Root cause: `TestAppRestart`'s `restarted-app` content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, and I reproduced live that the device (`edge-dev`) cannot reach the registry mirror at `192.168.170.2:5000` while the SDN VM reaches it instantly (200 in 7ms) — the same device→mirror SDN packet-forwarding fault diagnosed for all seven earlier failures in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`). This is now the eighth test hit by the identical signature, so it shares the same root cause as the earlier failures in this run — an evetest SDN networking issue, not an EVE/pillar bug. Per the ledger, this exact connect-timeout signature had never appeared before tonight (2026-12-02), so it is not a previously-known recurring issue (distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug that hangs silently with no error logged at all). No PR diff was given for this investigation, so no relatedness judgment is provided.
#### TestAppTeardownWithRemovedAdapter

##### Failure

```
timed out after 10m0.001859958s (excluding download) waiting for app "b0a7a9ac-5d64-4c0c-aafd-3f9970b35da5" (app-with-adapter) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (11% CPU, no swap, 73% memory committed), ruling out overcommit. This is sufficient confirmation.

###### Root cause

This is the **ninth** test in tonight's run hit by the identical fault already diagnosed eight times earlier in this same run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`) — a device→registry-mirror SDN packet-forwarding fault, not an EVE/pillar bug. `app-with-adapter`'s content tree is stuck in `RESOLVING_TAG` trying to resolve `library/nginx:stable` via the mirror at `192.168.170.2:5000`. I reproduced it live just now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out after 5s with no connection established, while the identical request from the SDN VM returns `HTTP 200` in 11.6ms — confirming the mirror is healthy but packets from the device subnet never reach it, exactly matching the pattern established for all eight prior failures tonight. The broker host (`pve-kratos`) is healthy (11% CPU, no swap used, 73% of memory committed to running VMs), ruling out host overcommit. Per the ledger, this exact connect-timeout signature (and `TestAppTeardownWithRemovedAdapter` specifically) has never appeared before tonight (2026-12-02), so this is a new issue as of this run, not a previously-known recurring one — distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug, which hangs silently with no error logged at all.
#### TestHaltAfterImmediateDeactivate

##### Failure

```
timed out after 5m0.000499929s (excluding download) waiting for app "9a086592-ad60-4397-bc03-4e9873a6dd29" (halted-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (37% CPU, no swap, 73% memory committed), ruling out broker overcommit.

**Root cause:** `TestHaltAfterImmediateDeactivate`'s `halted-app` is stuck in `RESOLVING_TAG`, same as the nine earlier failures investigated in this run. Its `ContentTreeStatus` shows the identical error: `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (retry attempt 2 and climbing). I reproduced it live just now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 4ms — the registry mirror is healthy, but the device subnet's packets never reach it. This is the tenth test hit by this same device→registry-mirror SDN packet-forwarding fault in tonight's run, not an EVE/pillar bug. Per the ledger, this exact connect-timeout signature is new as of tonight (2026-12-02) and has not appeared in prior nightly runs — it is distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug, which hangs silently with no error logged.
#### TestHaltUnresponsiveGuest

##### Failure

```
app "3684931b-808d-4729-af48-0e2915d52e75" (unresponsive-app) on device "edge-dev" download stalled at 0% for more than 5m0s
```

##### Claude's conclusion

No specific ledger history for this exact DNS/egress failure signature or for `TestHaltUnresponsiveGuest`, so this is a new entry rather than a documented recurring one. No PR diff was supplied, so no RELATED line is needed.

###### Root cause

Live inspection confirms the download is stalled on DNS resolution, not the actual transfer: `unresponsive-app`'s content-tree error shows repeated `client.Do failed: ... lookup dl-cdn.alpinelinux.org on 10.16.16.25:53: ... i/o timeout`, and live `nslookup`/`dig` from the device against `10.16.16.25` (the SDN's `dnssrv-dns-server` instance) time out even though ICMP to that address is instant (<1ms). Tracing into the SDN VM's `endpoint-dns-server` netns shows why: `dnsmasq` is up and actively forwarding the query (`forwarded dl-cdn.alpinelinux.org to 8.8.8.8` / `to 1.1.1.1` in its log), but `ping` to both `8.8.8.8` and `1.1.1.1` from that same netns gets 100% packet loss — this SDN VM's egress path to the real internet is dead, so any non-overridden hostname (like the alpine cloud-image CDN) can never resolve, and the app's volume download can never start, which is exactly what trips the test's 5-minute stall timeout. The broker host (`pve-kratos`) itself is healthy (25% CPU, no swap), ruling out host overcommit.

This looks related to the earlier `TestPurgeNeverActivatedApp` failure already investigated in this same run (`live-investigation.md`): both occur on the same evetest client/SDN session and both boil down to this specific SDN VM silently failing to forward traffic destined for the outside world (there it was TCP SYNs to the local registry mirror being dropped; here it's UDP DNS queries to public resolvers going unanswered) — consistent with one broken network-egress path in this session's SDN VM rather than two unrelated bugs. Neither this exact signature nor `TestHaltUnresponsiveGuest` appears anywhere in `live-ledger.md`, so this is not a previously-documented recurring issue — it's new (or at least newly observed) in tonight's run.
#### TestWorkerPoolSaturation

##### Failure

```
timed out after 15m0.000498889s (excluding download) waiting for app "16fc56d6-80c2-4f28-8960-7e382b4ed9da" (pool-app-0) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

This matches exactly — eleventh test now, same signature.

###### Root cause

`pool-app-0`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (retry attempt 7+ and still climbing). I reproduced this live right now: `curl --max-time 5` from device `edge-dev` to `http://192.168.170.2:5000/v2/` times out (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 4ms — the registry mirror is healthy, but the device subnet's packets never reach it. This is the **eleventh** test in this same run hit by the identical device→registry-mirror SDN packet-forwarding fault already diagnosed in `live-investigation.md` (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`, `TestHaltAfterImmediateDeactivate`), not an EVE/pillar bug — the broker host is healthy (13% CPU, no swap, 75% VM memory committed), ruling out overcommit. Per the ledger, this exact connect-timeout signature is new as of tonight (2026-12-02) and had never appeared in prior nightly runs before this one, so it is not a previously-known recurring issue (distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug, which hangs silently with no error logged).
#### TestVMAppPurgeAfterPowerCycle

##### Failure

```
timed out after 10m0.000326613s (excluding download) waiting for app "1e787341-5dbd-46fc-b408-45ddd23e447a" (purge-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

No prior occurrence of this exact signature or this test in the ledger — consistent with the earlier findings in this run that this is new tonight.

**Root cause:** `TestVMAppPurgeAfterPowerCycle`'s `purge-app` is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (now at retry attempt 5). I reproduced this live right now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 6ms — the registry mirror is healthy, but the device subnet's packets never reach it. The broker host (`pve-kratos`) is healthy (9% CPU, no swap, 75% VM memory committed), ruling out host overcommit.

This is the same root cause as all 11 earlier failures already diagnosed in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`, `TestHaltAfterImmediateDeactivate`, `TestHaltUnresponsiveGuest`, `TestWorkerPoolSaturation`) — an SDN device→registry-mirror packet-forwarding fault, not an EVE/pillar bug. Neither this exact connect-timeout signature nor this test appears anywhere in the ledger, so it is not a previously-known recurring issue — it's new as of tonight's run (2026-12-02), now affecting a twelfth test via the same broken session-wide network-egress path.
#### TestLotsOfApps

##### Failure

```
timed out after 15m0.000354557s (excluding download) waiting for app "ef460f47-49a7-495d-af2a-0bd718ac5735" (restarted-app-0) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

No matches — this exact test and signature are new to the ledger, consistent with the rest of this run's findings.

###### Root cause

This is the same device→registry-mirror SDN packet-forwarding fault already diagnosed 12 times earlier in this same run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, and others in `live-investigation.md`). `restarted-app-0`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live just now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 4ms — the registry mirror is healthy, but packets from the device subnet never reach it. The broker host (`pve-kratos`) is healthy (11% CPU, no swap, 75% VM memory committed), ruling out host overcommit. This is now the **13th** test in tonight's run hit by the identical session-wide SDN egress fault, not an EVE/pillar bug. Neither this test nor this exact signature appears in `live-ledger.md`, so it is new as of tonight (2026-12-02), not a previously-known recurring issue.
#### TestVGAPassthroughNoHostAccess

##### Failure

```
timed out after 5m0.00013627s (excluding download) waiting for app "6b2a424e-ea0a-4757-8455-65b958b200cf" (vga-passthrough-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker is healthy (9% CPU, no swap used), ruling out host overcommit as a cause.

###### Root cause

This `TestVGAPassthroughNoHostAccess` failure shares the exact same root cause as all 13 earlier failures already diagnosed in this run (`TestPurgeNeverActivatedApp`, `TestAppInstanceMetadata`, `TestAppUserData`, `TestAppUserDataEscapedQuotes`, `TestAppUserDataRuncmdExpansion`, `TestAppUserDataRuncmdSpaces`, `TestAppLogs`, `TestAppRestart`, `TestAppTeardownWithRemovedAdapter`, `TestHaltAfterImmediateDeactivate`, `TestHaltUnresponsiveGuest`, `TestWorkerPoolSaturation`, `TestVMAppPurgeAfterPowerCycle`, `TestLotsOfApps`). `vga-passthrough-app`'s content tree is stuck in `RESOLVING_TAG` with the identical error `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live just now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in ~5ms — the registry mirror is healthy, but packets from the device subnet never reach it, the same session-wide SDN device→mirror packet-forwarding fault that has now affected the 14th test in this run. This is not an EVE/pillar bug. Per the ledger, this exact connect-timeout signature is new as of tonight (2026-12-02) and had not appeared in any prior nightly run before this one, so it is not a previously-known recurring issue — it is distinct from the ledger's older "wedged resolver / missing `context`" `RESOLVING_TAG` bug, which hangs silently with no error logged at all.
#### TestContainerdCPUs

##### Failure

```
timed out after 10m0.000641832s (excluding download) waiting for app "e4dac731-a47d-44ee-976c-36eb4cc62695" (cgroup-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (10% CPU, no swap, 76% VM memory committed), ruling out overcommit. No ledger matches for this exact test or signature.

This `TestContainerdCPUs` failure shares the identical root cause as all 14 earlier failures already diagnosed in this same run (`TestPurgeNeverActivatedApp` through `TestVGAPassthroughNoHostAccess` in `live-investigation.md`). `cgroup-app`'s content tree is stuck in `RESOLVING_TAG` with the exact same error: `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live just now: `curl --max-time 5` from the device `edge-dev` to `http://192.168.170.2:5000/v2/` times out after 5s (`http_code=000`), while the identical request from the SDN VM returns `http_code=200` in 8ms — the registry mirror is healthy, but packets from the device subnet never reach it. This is now the **15th** test in tonight's run hit by the same session-wide SDN device→mirror packet-forwarding fault, not an EVE/pillar bug. The broker host (`pve-kratos`) is healthy (10% CPU, no swap, 76% VM memory committed). Neither this test nor this exact connect-timeout signature appears in `live-ledger.md`, so it's new as of tonight (2026-12-02), not a previously-known recurring issue.

### TestDatastoreSuite: failure analysis

#### TestLocalDatastore

##### Failure

```
timed out after 10m0.000151738s (excluding download) waiting for app "99b0fe2f-3ac9-4b1b-9958-9e4b37b33f04" (local-datastore-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

That stray `evetest sdn logs` background task (a streaming command I started earlier but didn't need) was just stopped after hitting its time limit — no action needed, it wasn't part of the final analysis.

### TestDeviceConnectivitySuite: failure analysis

#### TestDNSFunctionality

##### Failure

```
timed out after 5m0.000301388s (excluding download) waiting for app "57bd8b59-5a4f-4afa-b8c0-96845a2c2552" (dns-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause analysis

**Live evidence:** `dns-test-app`'s `AppInstanceStatus` is correctly logging (not silently wedged) retried download errors every ~1 minute: `error getting manifest: Get "https://192.168.170.2:5000/v2/": ... i/o timeout` and the same for plain HTTP, sourced from `172.30.3.10` (ethernet3, the Local NI's uplink for this phase of the test). I confirmed live that **all four of the device's management interfaces** (eth0–eth3), not just eth3, fail both ICMP ping and a TCP/HTTP curl to the SDN's local OCI registry at `192.168.170.2:5000` — ruling out this being specific to the eth3 port that the test deliberately gives broken DNS.

Packet tracing on the SDN VM shows the device's echo requests *do* arrive at and get forwarded through the per-network router namespace (`network-network3`), get masqueraded to the SDN's own address (`192.168.170.4`), and go out the SDN's `eth4` uplink toward `192.168.170.2` — but no reply ever comes back. Yet pings/curls issued directly from inside the SDN's own namespaces reach `192.168.170.2:5000` instantly (`200 OK`, ICMP replies with low RTT). So the registry itself is healthy; only the forwarded/NAT'd path from the device is broken, and this reproduces consistently right now. Broker host load (10% CPU, 74% memory, no swap) is healthy, ruling out host overcommit.

This is a distinct signature from the extensively-documented, recurring "`RESOLVING_TAG`, wedged resolver, no `context`/timeout" bug that appears repeatedly in `live-ledger.md` since 2026-11-15 — in those cases the registry is confirmed reachable again on manual check and no error is ever logged by the resolver. Here the downloader is behaving correctly (logging explicit dial timeouts and retrying on schedule); the registry is simply unreachable through the device's NAT'd path, live, right now. I didn't find this specific signature (device-wide registry unreachability through the SDN's NAT, not interface-specific) anywhere in the ledger, so this looks like a new/previously-unrecorded SDN-infrastructure issue, not a recurrence. It's also not shared with the two earlier `TestDNSFunctionality` ledger entries ("eth2 no DNS server available"), which are about the DPC connectivity-check phase, not image pulling. The other four tests in tonight's run (`TestPNACWithoutProxy/WithProxy`, `TestDHCPIPv4Only`, `TestStaticIPv4Only`) all passed — consistent with them not deploying any app/image, so this failure is isolated to the registry-NAT path that only `TestDNSFunctionality`'s Phase 4 app deployment exercises.

No PR diff was supplied for this investigation.
#### TestPortFailover

##### Failure

```
timed out after 5m0.000298697s (excluding download) waiting for app "5161d1a4-801a-4344-9e21-0c240cc372eb" (failover-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause analysis

Live evidence on the paused device confirms `failover-app`'s volume is stuck at `RESOLVING_TAG` due to an actively-retried (not silently dropped) download error: `Get "https://192.168.170.2:5000/v2/": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (and the same over plain HTTP), with "have retried 2 times" showing the downloader is working correctly but the registry is simply unreachable. I confirmed live that **both** of the device's interfaces (eth0 and eth1) reach their respective SDN gateways fine but cannot reach `192.168.170.2:5000` at all (100% ping loss from either), while the SDN itself reaches the registry directly with `200 OK`. A conntrack entry on the SDN shows the NAT'd connection (`192.168.170.4:56952 -> 192.168.170.2:5000`) was created but shows 0 packets/0 bytes in both directions — the forwarded path is broken, not just one interface's. Broker host load is healthy (75% memory, no swap), ruling out resource contention.

This is the same failure signature, on the same SDN, as the `TestDNSFunctionality` failure already investigated earlier in this run (recorded in `live-investigation.md`): device-wide inability to reach the SDN's local OCI registry through NAT, with the registry itself healthy. Since that failure isn't interface-specific either, this strongly corroborates a shared root cause — an SDN-side NAT/forwarding problem for this run, not something specific to port-failover logic or a regression in EVE's downloader/resolver code. I did not find this specific "registry unreachable through NAT" signature in `live-ledger.md`, so per that history this looks like a new/previously-unrecorded SDN-infrastructure issue in this run's environment, not a known recurring bug (which instead documents a different, silently-dropped-resolve-request issue since 2026-11-15).

No PR diff was supplied for this investigation.
#### TestIntermittentConnectivity

##### Failure

```
timed out after 5m0.0010091s (excluding download) waiting for app "eb88911b-c364-4501-a604-cd46a7852e5d" (intermittent-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (9% CPU, 74% memory, no swap) — rules out resource contention as a cause.

###### Root cause

This is the same registry-unreachable-through-NAT signature already found twice earlier in this run. Live evidence: `intermittent-test-app`'s volume is stuck at `RESOLVING_TAG` with an actively-retried (not wedged) downloader error, `Get "https://192.168.170.2:5000/v2/": dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (have retried 2 times). I confirmed live that the device still gets 100% ping loss and an HTTP timeout to `192.168.170.2:5000`, while the SDN itself reaches the same registry instantly with `200 OK` over plain HTTP — identical to what was found for `TestDNSFunctionality` and `TestPortFailover` earlier in this run. Broker host load is healthy (9% CPU, 74% memory, no swap), ruling out resource contention.

This clearly shares the same root cause as the `TestDNSFunctionality` and `TestPortFailover` failures already investigated in this run — an SDN-side NAT/forwarding break for this run's environment that makes the device unable to reach the local OCI registry, independent of which test or interface is involved. This specific "registry unreachable through NAT, device-wide" signature doesn't appear in `live-ledger.md`'s history, so per the ledger this is a new/previously-unrecorded SDN-infrastructure issue for this run, not a known recurring product bug (the ledger does separately document an unrelated, older `TestIntermittentConnectivity` SIGPIPE/status-141 SSH flake from a different night, which this is not).
#### TestMgmtTrafficRoutedViaApp

##### Failure

```
timed out after 5m0.001022442s (excluding download) waiting for app "5e572a81-9cfc-482a-8063-c4499bfe512d" (mgmt-gw-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed — this matches the exact pattern seen three times already this run.

###### Root cause

This failure shares the same root cause as the `TestDNSFunctionality`, `TestPortFailover`, and `TestIntermittentConnectivity` failures already investigated earlier in this run (documented in `live-investigation.md`): the device cannot reach the SDN's local OCI registry at `192.168.170.2:5000` through NAT. Live evidence: `mgmt-gw-app`'s volume is stuck at `RESOLVING_TAG` with an actively-retried (not wedged) downloader error — `Get "https://192.168.170.2:5000/v2/": dial tcp ...->192.168.170.2:5000: i/o timeout` (retried 1+ times on schedule) — on both device interfaces (ethernet0/10.60.10.104 and ethernet1/10.60.20.127). I confirmed live that the device gets 100% ping loss and an HTTP connection timeout to `192.168.170.2:5000` from both interfaces, while `curl` from inside the SDN directly reaches the same registry instantly with `200 OK`. Broker host load is healthy (9% CPU, no swap, 75% memory assigned to VMs), ruling out resource contention. This is clearly a 4th occurrence of the same SDN-side NAT/forwarding break affecting this run's environment, device-wide and independent of the specific test or app, rather than a bug in EVE's downloader/resolver or in `TestMgmtTrafficRoutedViaApp`'s own logic. This specific signature does not appear in `live-ledger.md`'s history, so it's a new/previously-unrecorded SDN-infrastructure issue for this run, not a known recurring product bug.
#### TestVLANSubinterfaces

##### Failure

```
timed out after 5m0.000904086s (excluding download) waiting for app "cefc598b-9a15-46e2-9dbd-46bb0cb1db56" (vlan20-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (13% CPU, no swap, 76% memory assigned to VMs) — rules out resource contention as a cause here too.

**Root cause:** This `TestVLANSubinterfaces` failure shares the exact same root cause already identified four times earlier in this run (`TestDNSFunctionality`, `TestPortFailover`, `TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`): the device cannot reach the SDN's local OCI registry at `192.168.170.2:5000` through NAT. Live evidence: `vlan20-app`'s volume is stuck at `RESOLVING_TAG` with an actively-retried downloader error — `Get "https://192.168.170.2:5000/v2/": dial tcp 172.22.10.15:0->192.168.170.2:5000: i/o timeout` (retried 2 times on schedule, not silently wedged). I confirmed live that both the device's base interface and its VLAN subinterface (vlan10) get 100% ping loss and HTTP timeouts to `192.168.170.2:5000`, while `curl` issued directly from inside the SDN reaches the same registry instantly (`200 OK`) — so this is device-wide, not specific to VLAN tagging. Broker host load is healthy (13% CPU, no swap), ruling out resource contention. This is a 5th occurrence of the same SDN-side NAT/forwarding break affecting this run's environment, device-wide and independent of the specific test; this signature does not appear in `live-ledger.md`'s history, so it's a new/previously-unrecorded SDN-infrastructure issue for this run, not a known recurring product bug.
#### TestVLANSubinterfacesOnTopOfLAGs

##### Failure

```
timed out after 5m0.001499879s (excluding download) waiting for app "341ebca3-2184-4667-a916-4babb8a0ba9e" (vlan20-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: same device-wide NAT/forwarding break to the SDN's local registry, reproduced live again on this device. This is the 6th occurrence in this run.

This `TestVLANSubinterfacesOnTopOfLAGs` failure shows the exact same signature as five earlier failures in this run (`TestDNSFunctionality`, `TestPortFailover`, `TestIntermittentConnectivity`, `TestMgmtTrafficRoutedViaApp`, `TestVLANSubinterfaces`): `vlan20-app`'s volume is stuck in `RESOLVING_TAG` with actively-retried (not wedged) downloader errors — `Get "https://192.168.170.2:5000/v2/": dial tcp 172.22.10.15:0->192.168.170.2:5000: i/o timeout` — and I reproduced it live just now: `curl` from the device times out connecting to `192.168.170.2:5000` while `curl` from inside the SDN reaches the same registry instantly with `HTTP 200`. Broker host load is healthy (19% CPU, 0 swap used), ruling out resource contention. This is clearly the same SDN-side NAT/forwarding break already identified five times earlier in this run, device-wide and independent of the specific test, bond/VLAN configuration included. Per `live-ledger.md`, this specific "registry unreachable through NAT, device-wide" signature doesn't appear in prior nightly history, so it remains a new/previously-unrecorded SDN-infrastructure issue affecting only tonight's environment, not a known recurring product bug.

### TestHardwareSuite: failure analysis

#### TestUSBFlashDriveHotplug

##### Failure

```
timed out after 10m0.002092106s (excluding download) waiting for app "296d10ee-3534-408b-82f8-1557844db40c" (usb-flash) on device "hardware-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence on the paused device confirms the failure is a genuine network-reachability problem, not an app- or pillar-level bug: `usb-flash`'s content tree is wedged in `RESOLVING_TAG`, and its `appErr` shows a loop of explicit (not silently wedged) `dial tcp 172.20.20.22:0->192.168.170.2:5000: i/o timeout` errors on every retry attempt across the full 10 minutes. Re-running the same curl live from the device still times out. A live tcpdump on the SDN VM's `eth1` during a fresh device-side `curl` attempt shows the SYN (masqueraded to `192.168.170.7:41054`) leaving for `192.168.170.2:5000` and being retransmitted five times with **zero replies** — yet `curl` run directly from the SDN VM itself to the same `192.168.170.2:5000` succeeds instantly and repeatedly (`200 OK` in ~3ms each time). Routing/NAT/firewall config on the SDN VM (route tables, `ip rule`, iptables FORWARD/POSTROUTING counters) all look correct, so the packet loss is happening beyond the SDN VM, between it and the shared registry/broker network — i.e. an infrastructure-level path problem for NAT'd/forwarded traffic specifically, not a code defect in EVE's downloader/resolver.

This does **not** match the well-known recurring `RESOLVING_TAG` signature already in the ledger (missing `context`/deadline in `pkg/pillar/cmd/downloader/resolveimg.go`/`resolveconfig.go`/`syncop.go`, which manifests as a silently wedged goroutine with *no* `ResolveStatus`/error ever logged). Here the resolver is actively retrying and logging explicit connect-timeout errors every ~60s, which is a different failure mode (real network unreachability vs. a hung unbounded call). `TestHardwareSuite`/`TestUSBFlashDriveHotplug` has no prior entries in `live-ledger.md` at all, so this is a first-time occurrence, not a known/recurring issue. Broker host load (15% CPU, no swap, 80% of RAM assigned but not exhausted) doesn't show obvious overcommit, though 12 concurrent evetest sessions are sharing the same broker/registry path, which is consistent with an intermittent broker-network issue rather than host overload. No PR diff was supplied for this investigation.

### TestKubeRegistrationSuite: failure analysis

#### TestKubeRegistrationClusterSetup

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "native-k8s-cluster" (device "edge-dev2")
```

##### Claude's conclusion

Nothing relevant there — this is purely a network-egress issue, not a controller-side problem. I have enough evidence for a root-cause conclusion.

**Root cause:** All three cluster nodes (edge-dev1/2/3) got stuck in an infinite `kube-init` retry loop — `/persist/kubelog/k3s-install.log` on each shows `k3s binary missing at /var/lib/k3s/bin/k3s — retrying in 5s` every 5s for the entire test window, because the k3s-upgrade step first needs to `curl https://github.com/k3s-io/k3s/releases/download/.../sha256sum-amd64.txt`, which fails with "exit status 22" since DNS resolution of `github.com` via the SDN's DNS proxy (`10.16.16.25`) never completes ("Could not resolve host: github.com" after a ~53s hang). I traced this to the SDN's `endpoint-dns-server` network namespace (the dnsmasq instance that forwards non-static lookups to its configured upstreams `8.8.8.8`/`1.1.1.1`): from inside that namespace, both ICMP and a direct UDP:53 query to `8.8.8.8` time out completely, while static/local entries (e.g. `adam.evetest`) resolve instantly and the SDN VM's own main network namespace (using a different resolver, `192.168.170.1`) can resolve `github.com` fine. So the SDN's dedicated DNS-proxy namespace has no working egress to the public DNS upstreams it's configured to forward to — since k3s is no longer pre-baked into the image and must be downloaded at boot, every node blocks forever on this, and the cluster never forms within the test's ~30-minute wait.

This does not match any of the previously-logged failures for this test in `live-ledger.md` (which document a *different* root cause: nodes racing into independent single-node k3s bootstrap due to a `cluster-init.sh`/zedkube timing race, first seen 2026-11-15/19). No entry in the ledger mentions k3s-binary-missing/DNS-resolution-timeout, so this is a new failure signature — likely an SDN/test-infrastructure egress problem (or a change to how/when k3s is fetched) rather than a recurrence of the known pillar race condition. `evetest broker status` shows the host otherwise healthy (13% CPU, no swap), ruling out general resource contention as the cause.
#### TestKubeRegistrationAddNode

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationAddNode builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This confirms the timeline: `TestKubeRegistrationClusterSetup` failed at 01:49:37 (after the ~43-minute timeout investigated in `live-investigation.md`), and `TestKubeRegistrationAddNode` then immediately fatal-failed at its `requireKubeRegCluster` precondition check since no cluster existed to add a node to.

**Root cause:** This is a direct cascading failure from the sibling test `TestKubeRegistrationClusterSetup`, which failed in this same run at 01:49:37 after its cluster never formed (per `live-investigation.md`: k3s binaries couldn't be fetched because the SDN's DNS-proxy network namespace has no working egress to its public DNS upstreams, 8.8.8.8/1.1.1.1). `AddNode`'s own stack trace shows it failing at `requireKubeRegCluster` (helpers_test.go:146) — a precondition guard that fatals immediately when no cluster exists — confirming `AddNode` never got to execute any of its own logic. This is not a recurrence of the previously-known `live-ledger.md` failure mode (an independent zedkube/`cluster-init.sh` race causing nodes to bootstrap single-node clusters, first seen 2026-11-15/19); the new DNS-egress signature identified in this run's `ClusterSetup` investigation is unprecedented in the ledger. No new evidence is needed here since this test's failure is entirely explained by its upstream dependency failing.
#### TestKubeRegistrationLonghornDisks

##### Failure

```
No cluster was set up: TestKubeRegistrationSuite/TestKubeRegistrationLonghornDisks builds on the cluster that TestKubeRegistrationClusterSetup forms, so it only runs as part of TestKubeRegistrationSuite
```

##### Claude's conclusion

This failure is directly explained by the same chain documented in `live-investigation.md`: this is a third test in the same `TestKubeRegistrationSuite` run (`TestKubeRegistrationLonghornDisks`), which — like `TestKubeRegistrationAddNode` — fatals immediately at its `requireKubeRegCluster` precondition check because `TestKubeRegistrationClusterSetup` never formed a cluster. The root cause traces back to the SDN's `endpoint-dns-server` network namespace having no working egress to its public DNS upstreams (8.8.8.8/1.1.1.1), which blocked every node's k3s binary download in an infinite `kube-init` retry loop, so the cluster timed out after ~43 minutes. This is not a new/independent bug — it's a cascading downstream failure of the exact same root cause already identified for `TestKubeRegistrationAddNode` earlier in this run. Checking the ledger, this DNS-egress signature has no prior occurrence (the previously known recurring issue, first seen 2026-11-15/19, was an unrelated zedkube/`cluster-init.sh` single-node-bootstrap race), so this remains a new failure mode rather than a recurring one.

### TestLPSSuite: failure analysis

#### TestProfile

##### Failure

```
timed out after 5m0.001206248s (excluding download) waiting for app "a166f318-a512-4a38-b9ad-2b20d025f80c" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live evidence shows `lps-app`'s content-tree resolve is genuinely stuck on a network-level failure, not a pillar bug: the device's download logs report `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, and I confirmed this live — `evetest eve ssh` to the device still times out connecting to the SDN registry at `192.168.170.2:5000` right now. A packet capture on the SDN VM shows why: SYNs from the device, NAT'd out `eth1` toward `192.168.170.2:5000`, are retransmitted repeatedly over tens of seconds with **no SYN-ACK ever returned**, while a direct curl issued *from the SDN VM itself* to the same `192.168.170.2:5000` succeeds instantly every time (<10ms). So the registry is up and answering locally-originated connections, but something in the forwarded/NAT'd path from the guest device is dropping the handshake — not a conntrack-table or resource exhaustion issue (conntrack is at 22/65536 entries, no drops in iptables counters), and the broker host itself (`pve-kratos`) is healthy (13% CPU, 80% memory, no swap).

Pillar itself is behaving correctly here (actively retrying with backoff, logging the error each time), which rules out the previously-documented downloader bug in the ledger where `resolveconfig.go`/`syncop.go` lack a `context` import and the resolver silently wedges forever with zero retry logging (seen on 2026-11-15, -17, and elsewhere for `TestFlowLog`/other apps) — that signature always shows *no* retry/log activity, whereas this one shows active, correctly-logged retries hitting a real timeout. It also only partially matches the one prior `TestLPSSuite/TestProfile` ledger entry (same date's earlier run, this run #83): that one saw registry `500` errors plus an mgmt-port-not-ready delay and still finished ~30–50s late; tonight's failure is a full, sustained connection timeout to the same registry IP that never resolves within the 5-minute window. I found no prior ledger entry with this exact "SYN never ACKed via NAT, but fine direct from SDN" signature, so this looks like a new manifestation of registry-network flakiness on this broker, not a previously-tracked recurring issue — likely some form of forwarded-flow packet loss on the Proxmox vSwitch between the SDN VM and the shared local registry host.
#### TestRadioSilence

##### Failure

```
timed out after 5m0.001362019s (excluding download) waiting for app "08e40c39-796a-4e5a-abde-2366dae4177e" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Same signature confirmed: registry answers instantly when queried directly from the SDN VM, but the device's downloader keeps timing out dialing it through the NAT'd path — identical to what was already seen in this run.

###### Root cause

`lps-app`'s content tree is wedged in `RESOLVING_TAG` with `ContentTreeStatus` showing repeated `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` (actively retrying, "have retried 2 times"), while `curl` to `192.168.170.2:5000/v2/` issued directly from the SDN VM returns `200` in ~5ms. `zedbox` (pid 2900) is alive and not watchdog-tripped, so this is not a pillar hang/crash — it's the device's forwarded/NAT'd connection to the local registry on this broker's SDN not completing its handshake.

This is the same root cause as the earlier `TestProfile` failure already investigated in this same run (`live-investigation.md`): identical device (`edge-dev`), identical registry IP/port, identical "SYN/dial times out via NAT but registry answers fine when queried directly from the SDN VM" signature, with pillar correctly logging retries both times — ruling out the separately-documented, unrelated "wedged resolver with no retry logging" bug from the ledger (missing `context` import in `resolveimg.go`/`syncop.go`, seen on 2026-11-15/17 for `TestFlowLog` and others). I found no prior ledger entry matching this exact NAT-timeout-but-direct-success signature, so per the earlier investigation this looks like broker-level registry-network flakiness (likely Proxmox vSwitch packet loss on the forwarded path) rather than a previously known recurring issue — and this failure is best explained as a second symptom of that same ongoing problem within tonight's run, not a new independent bug.
#### TestAppLocalInfo

##### Failure

```
timed out after 5m0.000968375s (excluding download) waiting for app "e2e8e1fe-00c2-4b34-8935-d0c14817dd94" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This is the identical signature already confirmed twice earlier in this same run (`TestProfile` and `TestRadioSilence` in `live-investigation.md`): `lps-app`'s content tree is wedged in `RESOLVING_TAG`, with `volumemgr`/downloader actively and correctly logging retries (`"have retried 2 times"`, backoff present) against `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`. I reproduced it live right now: `evetest sdn ssh curl ... 192.168.170.2:5000/v2/` from the SDN VM returns `200` instantly, while the identical curl run via `evetest eve ssh` from the device itself times out (exit 28, `000`). So the registry is healthy and answering locally, but the device's forwarded/NAT'd path to it is dropping the connection — pillar itself is behaving correctly (retrying with logging), ruling out the separately-documented "wedged resolver, no retry logging, missing `context` import" bug that recurs for `TestFlowLog`/`acl-app-1` elsewhere in the ledger.

This is the third occurrence of the exact same broker-level NAT/registry-connectivity failure within tonight's run (after `TestProfile` and `TestRadioSilence`), so it shares that root cause rather than being independent. The ledger has one prior, distinct `TestLPSSuite` entry for `TestAppLocalInfo` (post-reboot containerd snapshot desync, `CREATING_VOLUME`) and a separate `TestProfile` entry (registry `500`s + mgmt-port delay) — neither matches this "SYN/dial never completes via NAT but succeeds directly from SDN" signature, and a ledger-wide search found no prior entry with this exact signature before tonight. Broker status shows the host at 12% CPU, 78% memory assigned to VMs, no swap — not obviously overloaded, though 68/73 VMs are running, so some contention on the Proxmox vSwitch forwarding path remains the most plausible explanation, consistent with the earlier investigations' conclusion.
#### TestDevLocalInfo

##### Failure

```
timed out after 5m0.000494227s (excluding download) waiting for app "c0262ef7-19db-440a-8734-ce9a5a7d378d" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This is the exact same broker-level registry-connectivity failure already confirmed three times earlier in tonight's run (`TestProfile`, `TestRadioSilence`, `TestAppLocalInfo` in `live-investigation.md`). Live on the still-paused `edge-dev`, `lps-app-image`'s `ContentTreeStatus` is wedged at `State:101` (RESOLVING_TAG) with the identical error: `error getting manifest: ... dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, actively retrying with backoff ("have retried 2 times") — pillar is behaving correctly, not hung. I reproduced the asymmetry live: `curl http://192.168.170.2:5000/v2/` from the SDN VM itself returns `200` in ~3ms, while the same request issued through `evetest eve ssh` from the device times out after 10s (curl exit 28) — the registry is healthy but the device's NAT'd path to it isn't completing. Broker host (`pve-kratos`) is at only 14% CPU / 75% memory-assigned with no swap, so it's not obviously overloaded, consistent with the earlier findings that this looks like transient packet loss on the forwarded/NAT path rather than host contention.

This is the 4th occurrence of this specific signature within tonight's run alone, so it shares the same root cause as the three prior failures. It's distinct from the long-running, separately-documented "wedged resolver, no retry logging, missing `context` import" bug that recurs for `TestFlowLog`/`acl-app-1` in the ledger (first seen 2026-11-15) — that one shows a silent hang with zero logging, whereas tonight's shows active, correctly-logged retries against a real transport timeout. A ledger-wide search found no prior entry matching this exact "SYN/dial never completes via NAT but registry answers instantly when queried directly from the SDN VM" pattern before tonight, so it isn't a previously-known recurring issue — it appears to be a new broker/SDN-level network flake first manifesting in this run.
#### TestNetworkLocalChanges

##### Failure

```
timed out after 10m0.000235556s (excluding download) waiting for app "94763b03-67d3-46f0-90b3-b77345451a05" (lps-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker host is healthy (11% CPU, 74% memory assigned, no swap), consistent with the prior investigations' conclusion that this isn't host overload.

This is the 5th occurrence in tonight's run of the exact same signature already documented four times in `live-investigation.md` (TestProfile, TestRadioSilence, TestAppLocalInfo, TestDevLocalInfo): `lps-app-image`'s `ContentTreeStatus` is wedged in `RESOLVING_TAG` (State:101) with `volumemgr` actively and correctly retrying (`"have retried 3 times"`) against `error getting manifest: ... dial tcp ...->192.168.170.2:5000: i/o timeout`. I reproduced the asymmetry live right now: a curl to `192.168.170.2:5000/v2/` from the SDN VM itself returns `HTTP 200` in 3ms, while the identical curl from the device via `evetest eve ssh` times out completely (exit 28, 10s). `zedbox` is alive and not watchdog-tripped, ruling out a pillar hang. The broker host `pve-kratos` is healthy (11% CPU, no swap), so this is not host overload — it's the same broker/SDN-level NAT-forwarding flake toward the shared local registry affecting this run, not a new or independent bug. Per the earlier investigations, a ledger-wide search found no prior entry matching this exact signature before tonight, so this remains a new (not previously known/recurring) issue, now observed 5 times in this single run.

### TestLocalNetworkInstanceSuite: failure analysis

#### TestLocalNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000847119s (excluding download) waiting for app "0ee9fdb0-9ea6-4b94-9b13-8f0b158769a4" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host is healthy (11% CPU, 83% memory assigned, minimal swap) — this isn't environment contention.

###### Root cause

Live inspection confirms the `acl-app-1-image` content tree (`bf26e5e9-2ff9-44f8-80ff-b3cda8dd3b39`, tag-based reference `lfedge/evetest-ubuntu-ctr:1.0`) is permanently stuck at `State:101` (`RESOLVING_TAG`) with an empty `ContentSha256`, while the sibling `acl-app-2-image` content tree — using the same image but pinned by digest (`...@sha256:333e5cba...`) — resolved and downloaded fully (`State:108`, 100%). `/run/downloader/ResolveStatus/` on the device contains no entry at all for the stuck content tree (only a stale `restarted` marker), meaning the downloader's resolve goroutine never published a result, success or error. `zedbox` (pid 2881) is alive and not watchdog-tripped, confirming this is a wedged tag-resolve HTTP call against the registry rather than a crash — `zedmanager` logs show it repeatedly polling and finding the app still parked at `RESOLVING_TAG` every 5 seconds throughout the whole wait window.

This is an extensively documented, long-standing recurring issue per `live-ledger.md`: the identical signature — `acl-app-1`/`flowlog-test-app` hitting `RESOLVING_TAG` with no `ResolveStatus` ever published, isolated to tag-based (not digest-pinned) references, and traced to the downloader's OCI tag-resolve path lacking a `context`-based deadline — was first seen 2026-11-15 and has recurred repeatedly since (2026-11-17, twice on 2026-11-23, 2026-11-26, 2026-11-27, 2026-11-28). Tonight is at least the 8th occurrence of this same unfixed bug, not a new regression. Broker status shows the host healthy (11% CPU, no meaningful swap), ruling out resource contention as a contributing factor this time.

No PR diff was supplied for this investigation, so no relatedness verdict applies.

### TestNodeClusterResilienceSuite: failure analysis

#### TestDNIDandBackupDNID

##### Failure

```
timed out after 30m0.000206528s (excluding download) waiting for app "879adce6-b693-429f-83a9-762a7cc1b10e" (vm1) on device "edge-dev1" to reach RUNNING state (last state: CREATING_VOLUME)
```

##### Claude's conclusion

TestVMIRSStrandedReplicasRecovery already passed in this run, so TestDNIDandBackupDNID's failure doesn't share a cause with a sibling test here. I now have enough evidence to conclude.

###### Root cause

`vm1`'s root volume on `edge-dev1` is permanently wedged in `CREATING_VOLUME` (`VolumeStatus.State:109/PrepareDone`, no error) because the underlying Longhorn volume is stuck `robustness:faulted`/`detached` with `currentNodeID` empty. Live inspection shows why: at cluster bring-up (~01:22:48-49), Longhorn's instance-manager on `edge-dev1` tried to start both replicas (`pvc-71a0b7d0…-r-ed288437`, `pvc-9d2aabca…-r-0c01e11d`) before the `engine-image` DaemonSet had finished copying the `longhorn-engine` binary to `/var/lib/longhorn/engine-binaries/longhornio-longhorn-engine-v1.9.1/` on that node — `longhorn-manager` logs show `exec: ".../longhorn": stat ...: no such file or directory`, both replicas "crashed," and Longhorn never retried afterward (no log activity for either volume in the last 5+ minutes; the `cdi-upload-*` pod has sat `ContainerCreating` for 30 min with repeated `FailedAttachVolume`/"volume is not ready for workloads" events). The binary is present on the node now, but nothing re-triggers the attach, so it's permanently stuck rather than a transient slow-boot.

This is a boot-sequencing race in Longhorn's engine-image/instance-manager startup, not a pillar defect — confirmed by the sibling test `TestVMIRSStrandedReplicasRecovery` in this same suite run passing cleanly, so it doesn't share this root cause. The ledger has no prior entry for this exact mechanism under `TestDNIDandBackupDNID` (its two previous ledger entries, 2026-11-15 and a later rerun, were both a harness-side `FindDeviceHostingApp` stale-cache bug, unrelated to storage), but the broader class of "Longhorn volume/engine never attaches during cluster-startup CDI upload" has recurred before under other tests (`TestThreeNodesUpgrade` on two separate nights, and `TestMgmtProxy` with a different specific trigger) — so this is a new specific variant of a recurring class of flaky cluster-startup storage races, not a first-ever occurrence of the general symptom.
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

Host is healthy (2% CPU, no meaningful swap) — not an infra/resource-driven flake.

###### Root cause

This is the same known `zedkube`/`zedmanager` failover-detection deadlock documented extensively in the ledger for this exact test, confirmed live: `edge-dev1` is `EVE_DEVICE_STATE_SUSPECT` (deliberately powered off to force failover), and `kubectl get vmirs,vmi,pods -n eve-kube-app` returns "No resources found" on both surviving nodes `edge-dev2` and `edge-dev3`. `edge-dev3`'s zedbox logs are still looping right now, well past the 900s timeout, with the exact signature: `zedkube.checkAppsStatus` reporting `IsDNidNode:false ScheduledOnThisNode:false AppKubeStatus:NotInCluster`, `zedmanager.getKubeAppActivateStatus` logging `not designated ... onTheDevice false`, `publishAppInstanceStatus(...) suppressed`, and the kubevirt backend repeatedly confirming `failover-purge-app-9d7e4-1 confirmed absent`. So the purge issued after `edge-dev1`'s failover is never recognized as scheduled on a surviving node, no new-generation domain config is ever handed to `domainmgr`, and no VMIRS is ever created — exactly the test's assertion failure. `evetest broker status` shows the host at only 2% CPU with no swap, ruling out infra contention.

This is **not a new issue** — per `live-ledger.md` and this run's own `live-investigation.md`, this exact "zero VMIRS found" variant of this bug was first identified around 2026-11-15/2026-11-19 and has recurred on nearly every nightly run since (including multiple times already in this very run's investigation history), so tonight is simply the latest occurrence of this long-standing, unfixed `zedkube`/`zedmanager` deadlock. It does not share a root cause with the other failure already investigated in this run (`TestDNIDandBackupDNID`, a separate Longhorn/CDI boot-sequencing issue).

### TestSecuritySuite: failure analysis

#### TestAppVTPMProtectedFailurePreservesState

##### Failure

```

Timed out after 300.001s.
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
    <*fmt.wrapError | 0xae334d303a0>: 
    failed to execute script over SSH for app c1ba8a95-a9b6-45b6-9fdd-3cb07ce41900: Process exited with status 1 (stderr: ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory 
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
        msg: "failed to execute script over SSH for app c1ba8a95-a9b6-45b6-9fdd-3cb07ce41900: Process exited with status 1 (stderr: ERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 \nERROR:tcti:src/tss2-tcti/tcti-device.c:451:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpm0: No such file or directory \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-device.so.0 \nWARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused \nERROR:tcti:src/tss2-tcti/tcti-swtpm.c:613:Tss2_Tcti_Swtpm_Init() Cannot connect to swtpm TPM socket \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-swtpm.so.0 \nWARNING:tcti:src/util/io.c:262:socket_connect() Failed to connect to host 127.0.0.1, port 2321: errno 111: Connection refused \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:169:tcti_from_file() Could not initialize TCTI file: libtss2-tcti-mssim.so.0 \nERROR:tcti:src/tss2-tcti/tctildr-dl.c:269:tctildr_get_default() No standard TCTI could be loaded \nERROR:tcti:src/tss2-tcti/tctildr.c:430:Tss2_TctiLdr_Initialize_Ex() Failed to instantiate TCTI \nERROR: Could not load tcti, got: \"(null)\"\n)",
        err: <*ssh.ExitError | 0xae336eb33c0>{
            Waitmsg: {status: 1, signal: "", msg: "", lang: ""},
        },
    }
occurred
```

##### Claude's conclusion

###### Root cause

The test failed at the very first boot's `expectGuestTPMMarker` check (vtpm_state_test.go:201), not during the later fail-closed/corruption phase. Live device logs confirm `domainmgr` logged, at 01:35:02.2 (right before `doActivateTail`/`DomainCreate` at 01:35:06-07 for app `c1ba8a95...`):

```
Failed to setup vTPM for c1ba8a95-....1.1: failed to launch vTPM instance: ... Get "http://unix/launch?id=...": context deadline exceeded (Client.Timeout exceeded while awaiting headers)
```

This is the hardcoded 5s HTTP client timeout (`pkg/pillar/hypervisor/kvm.go:81`) on the request domainmgr sends to the in-device `vtpmd` control socket to launch the per-app swtpm instance. Because `DisableVirtualTPM` was false but the RPC timed out, `domainmgr` activated the domain anyway with `VirtualTPM:false`, and the live `/run/domainmgr/xen/xen1.cfg` for this domain indeed has no `tpm-tis`/`tpmdev` device at all — even though the `swtpm` process for this app did eventually start and is running on the host. That's exactly why the guest never got `/dev/tpmrm0`/`/dev/tpm0` and `tpm2_nvread` failed for the entire 5-minute `Eventually` window.

Current `evetest broker status` shows a healthy host (1% CPU, load ~1-4, 54% of memory assigned, no significant swap pressure) — notably less loaded than prior occurrences of this same signature. This is the identical "vtpm-manager launch RPC timeout under the hardcoded 5s client timeout" bug documented in the ledger for `TestAppVTPMIsolation` (2026-11-26) and `TestAppVTPMCorruptStateRetention`, both previously attributed to host memory overcommit (100%+ assigned, active swap). This specific test (`TestAppVTPMProtectedFailurePreservesState`) has no prior entry in the ledger, so it's a new test surfacing an already-known, recurring systemic issue — and since it reproduced here without the severe host overcommit seen in the earlier cases, it suggests the 5s timeout itself is marginal even under moderate load, not purely an environmental artifact.

### TestStorageSuite: failure analysis

#### TestVaultZvolTrimReclaimsBlocks

##### Failure

```
Timed out waiting for cluster node "edge-dev" to become ready
```

##### Claude's conclusion

###### Root cause

Live diagnostics show this is **not** a resource-starvation issue like the prior occurrences of this test's failure (2026-11-18, 11-19, 11-23, 11-26) — the paused `edge-dev` VM is actually idle and healthy (load average 0.14, ~97% CPU idle, no iowait, 6.5GiB free RAM), and the broker host (`pve-kratos`) is also healthy (14% CPU, 77% memory, no swap). Instead, `/persist/kubelog/k3s-install.log` shows `kube-init` stuck in an infinite retry loop since 01:41:14 with `download k3s hash: curl https://github.com/k3s-io/k3s/releases/download/...: exit status 22`, so the k3s binary was never installed (`kubectl: not found` on the device) and the cluster node could never become ready. Root cause traces to total loss of outbound internet connectivity on this test's SDN: DNS resolution for `github.com` fails on both the EVE device (`nameserver 10.16.16.25` → timeout, "no servers could be reached") and the SDN's own dnsmasq upstream, and a direct `curl`/`ping` to `1.1.1.1` from the SDN itself hung/timed out with no response at all — confirming the SDN container/VM had no working egress path to the internet, not merely a GitHub-specific or DNS-specific hiccup.

This specific signature (`k3s binary missing`, `download k3s hash ... exit status 22`) does not appear anywhere in `live-ledger.md`, so while `TestVaultZvolTrimReclaimsBlocks` failing with "Timed out waiting for cluster node ... to become ready" is a known recurring message for this test (first seen 2026-11-18, recurring 11-19/11-23/11-26), every prior instance was attributed to disk/CPU resource contention during first-boot kubevirt+CDI+longhorn bring-up — tonight's underlying mechanism (no outbound network egress from the SDN, so k3s itself can never even be downloaded) is a new and distinct cause. This looks like an SDN/broker-side infrastructure/networking fault for this particular client session rather than an EVE/pillar code defect.

### TestSwitchNetworkInstanceSuite: failure analysis

#### TestSwitchNI

##### Failure

```
timed out after 5m0.000356221s (excluding download) waiting for app "6b1be662-306a-426e-a3ee-523bb5f4b946" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause analysis

The device (`edge-dev`) is stuck in `RESOLVING_TAG` because its downloader cannot reach the SDN's local registry at `192.168.170.2:5000`, repeatedly logging `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` and retrying every ~1 minute (attempts 0–3+ observed). Live packet capture on the SDN's host-facing `eth1` confirms this is a real, currently-reproducible network fault, not a stuck resolver: the device's SYN packets are correctly SNAT'd to `192.168.170.10` and transmitted out `eth1` (5 retransmissions captured, no reply), yet a curl issued directly from the SDN VM's own stack to the same `192.168.170.2:5000` at the exact same instant succeeds in 5ms. This shows the registry and the general host network path are healthy — the failure is isolated to *forwarded/NATed* traffic from the device through the SDN to the broker host's registry, pointing to an infrastructure-level (SDN/broker NAT or firewall) issue rather than a pillar code defect.

This differs from the many prior `TestSwitchNetworkInstanceSuite`/`RESOLVING_TAG` entries in the ledger (first seen 2026-11-15, recurring through late November), which were all attributed to a silently-wedged resolver goroutine with no logged retries or errors due to a missing `context` import/timeout in `pkg/pillar/cmd/downloader`. Here the resolver is behaving correctly — it's actively retrying and logging explicit, real network timeouts — so this is a new failure signature for this suite, not a recurrence of that known bug. `evetest broker status` shows the host at 13% CPU but 80% of its RAM already committed to 72 running VMs; that load level isn't conclusive on its own, but combined with the one-sided SYN black-hole only affecting NATed traffic, it looks like an environment/broker-side networking problem for this specific session rather than an EVE regression. No PR diff was supplied for this investigation, so no relatedness judgment is given.
#### TestAirGapSwitchNI

##### Failure

```
timed out after 5m0.001096092s (excluding download) waiting for app "f95fbe5c-cb0a-49c2-88a8-9f3889cde99d" (app1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Same device IP (172.20.20.123) and same NAT path as before, confirming it's the identical SDN/broker forwarding fault, not anything specific to this test.

###### Root cause

`TestAirGapSwitchNI`'s `app1`/`app2` content trees are stuck permanently in `RESOLVING_TAG` because the device (`edge-dev`, `172.20.20.123`) cannot reach the SDN's local registry at `192.168.170.2:5000` — `ContentTreeStatus` shows repeated `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` retries (attempt 2+, logged). I reproduced this live just now: a `curl` from inside the device to that registry times out after 5s, while the identical `curl` run directly from the SDN VM succeeds in ~3.5ms — the registry is healthy, but forwarded/NATed traffic from the device through the SDN never arrives or never gets a reply. This is the exact same asymmetric-NAT black-hole already diagnosed for the earlier `TestSwitchNI`/`container-app` failure in this same run (recorded in `live-investigation.md`), so this failure shares that root cause rather than being independent — it's an SDN/broker-side network-forwarding fault for this session, not an EVE code defect. Per the ledger, `RESOLVING_TAG` timeouts are a long-recurring signature for this suite (first seen 2026-11-15, usually attributed to a missing-timeout/wedged-resolver bug), but tonight's instance is distinguishable: the resolver here is actively retrying with real, explicit network-timeout errors rather than silently wedging, matching the earlier-in-run diagnosis of an infrastructure NAT issue rather than the known missing-`context` downloader bug.
#### TestSwitchNetInstanceACLs

##### Failure

```
timed out after 5m0.001007806s (excluding download) waiting for app "48197f47-a4ec-48dc-bd3c-acf5c7c794cb" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host load is moderate (13% CPU, not swapping, 78% memory committed) — not obviously the driver, consistent with this being a network-path problem specific to this session rather than broad host contention.

###### Root cause

`acl-app-1`'s content tree is stuck in `RESOLVING_TAG` because the device cannot reach the SDN's local registry: the live `VolumeStatus`/`AppInstanceStatus` on `edge-dev` shows explicit, actively-retrying errors ("Retrying; attempt 2") of `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` for both `https` and `http` manifest fetches. I reproduced this live just now: `curl` to `192.168.170.2:5000/v2/` from the device times out after 5s, while the identical `curl` run directly from the SDN VM succeeds instantly (`200`, 29ms) — the registry is healthy, but forwarded/NATed traffic from the device through the SDN never gets a reply.

This is the same asymmetric-NAT black-hole root cause already diagnosed twice earlier in this same run (`TestSwitchNI`/`container-app` and `TestAirGapSwitchNI`/`app1`), recorded in `live-investigation.md` — same device IP (172.20.20.123), same registry, same symptom. It is distinguishable from the long-recurring ledger pattern (`RESOLVING_TAG` from a silently-wedged resolver goroutine with no logged errors, attributed to a missing `context`/timeout in the downloader, first seen 2026-11-15 and recurring many times since): here the resolver is actively retrying and logging real, explicit network timeouts, so this is the new infrastructure-level SDN/broker NAT issue seen earlier tonight, not the older unfixed downloader bug. Broker status shows moderate host load (13% CPU, no swap) that doesn't point to general contention, reinforcing that this is an SDN/broker network-forwarding fault for this session rather than an EVE code regression.
#### TestSwitchNetInstanceACLsWithFlowLog

##### Failure

```
timed out after 5m0.000538586s (excluding download) waiting for app "ebbe1802-92d5-444e-84c4-b4de5393bba3" (acl-app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This is the same asymmetric-NAT black-hole already diagnosed twice earlier in this same run (`TestSwitchNI`/`container-app` and `TestSwitchNetInstanceACLs`/`acl-app-1`, per `live-investigation.md`) — same device (`edge-dev`, 172.20.20.123), same SDN registry target (`192.168.170.2:5000`), same symptom, and now reproduced live a third time: `acl-app-1`'s `AppInstanceStatus` shows explicit, actively-retrying errors (`"Will retry in 1m0s; have retried 2 times"`) with `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` for both `https` and `http` manifest fetches. I just confirmed this directly: a `curl` to `http://192.168.170.2:5000/v2/` from the device hangs and times out (SYN sent, no reply), while the identical `curl` from the SDN VM itself succeeds instantly with `200 OK` — so the registry and general network path are healthy, and the fault is isolated to forwarded/NATed traffic from the device through the SDN.

`evetest broker status` shows the host at a modest 17% CPU and no swap use, so this isn't general host contention — it looks like a session-specific SDN/broker NAT/forwarding fault rather than host overload or an EVE code regression.

Per the ledger, `RESOLVING_TAG` timeouts on this exact test (`TestSwitchNetInstanceACLsWithFlowLog`/`acl-app-1`) are a long-recurring signature going back to 2026-11-15, historically attributed to a silently-wedged resolver goroutine (missing `context`/timeout in the downloader, no logged retries, empty `ResolveStatus`). Tonight's failure does not match that pattern — the resolver here is actively retrying and logging real, explicit network-timeout errors — so this is the same newly-observed infrastructure NAT issue seen twice earlier tonight, not the older known downloader bug.
#### TestSwitchNIWithMultiplePorts

##### Failure

```
timed out after 5m0.000886496s (excluding download) waiting for app "9114f08a-2af6-4901-a7cc-69439367ff2a" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host load is modest (10% CPU, no swap, 75% RAM committed) — not a clear contention driver, consistent with the earlier investigations' assessment that this is an SDN/broker network-forwarding issue rather than host overload.

###### Root cause

This failure shares the same root cause as the three earlier failures in this run (`TestSwitchNI`/`container-app`, `TestAirGapSwitchNI`/`app1`, `TestSwitchNetInstanceACLs`/`acl-app-1`, recorded in `live-investigation.md`): the device `edge-dev` (same IP 172.20.20.123) cannot reach the SDN's local registry at `192.168.170.2:5000`. Live `ContentTreeStatus` on the device shows `container-app-image` stuck at `State:101` (RESOLVING_TAG) with explicit, actively-retrying errors (`"Retrying; attempt 2"`, `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`). I reproduced it live just now: a curl from the device to that registry times out after 5s (`exit 28`), while the identical curl issued directly from the SDN VM succeeds in 7ms (`200 OK`) — confirming the registry is healthy and the fault is isolated to forwarded/NATed traffic from the device through the SDN, exactly as seen in the other three failures tonight. Broker host load is modest (10% CPU, no swap), ruling out general host contention as the driver.

Per the ledger, `RESOLVING_TAG` timeouts are a long-recurring signature for this suite going back to 2026-11-15, but historically attributed to a different mechanism — a silently-wedged resolver goroutine with no logged retries/errors (missing `context`/timeout in the downloader). Tonight's failure (like the other three in this run) does not match that older signature: the resolver is actively retrying with real, explicit network-timeout errors, pointing instead to a session-specific SDN/broker NAT or forwarding fault affecting all four of tonight's `TestSwitchNetworkInstanceSuite` failures, not an EVE code regression.
#### TestAccessVLANs

##### Failure

```
timed out after 5m0.000528395s (excluding download) waiting for app "0ab7ec53-3647-4971-a951-b6a0c1998aef" (vlan100-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Host load is modest (12% CPU, no swap), not indicating general contention — consistent with an isolated SDN/broker network-forwarding fault rather than host overload.

###### Root cause

`vlan100-app`'s content tree is stuck in `RESOLVING_TAG` because the device (`edge-dev`, IP `172.22.12.15`) cannot reach the SDN's local registry at `192.168.170.2:5000`: `AppInstanceStatus` shows explicit, actively-retrying errors (`"Retrying; attempt 2"`) with `dial tcp 172.22.12.15:0->192.168.170.2:5000: i/o timeout` for both the `https` and `http` manifest fetches. I reproduced this live just now: `curl` from inside the device to that registry hangs and times out after 5s (exit 28), while the identical `curl` issued directly from the SDN VM succeeds instantly (`200 OK`, 9ms) — so the registry and general network path are healthy, and the fault is isolated to forwarded/NATed traffic from the device through the SDN. Broker host load is modest (12% CPU, no swap), ruling out general contention.

This is the same asymmetric-NAT black-hole root cause already diagnosed five times earlier in this same run (`TestSwitchNI`, `TestAirGapSwitchNI`, `TestSwitchNetInstanceACLs`, `TestSwitchNetInstanceACLsWithFlowLog`, `TestSwitchNIWithMultiplePorts`, all recorded in `live-investigation.md`) — identical symptom and mechanism, so this is the sixth manifestation of the same session-specific infrastructure fault, not an independent bug. Per the ledger, `RESOLVING_TAG` timeouts are a long-recurring signature for this suite going back to 2026-11-15, but historically attributed to a different, silently-wedged-resolver mechanism (missing `context`/timeout in the downloader, no logged retries). Tonight's failures — including this one — don't match that older pattern since the resolver is actively retrying with real, explicit network-timeout errors, so this looks like a newly-observed, run-specific SDN/broker NAT/forwarding issue rather than a recurrence of the known downloader bug.
#### TestSwitchNIPortConfigRace

##### Failure

```
timed out after 5m0.000951259s (excluding download) waiting for app "fcd9c4cf-9d4d-4d1f-81f8-817913532f48" (container-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Broker load is modest (10% CPU, no swap, 75% RAM committed to VMs) — consistent with earlier checks tonight, not pointing to host contention.

###### Root cause

This failure shares the exact same root cause as all six earlier failures investigated in this run tonight (`live-investigation.md`): `container-app`'s content tree is stuck in `RESOLVING_TAG` because the device cannot reach the SDN's local registry at `192.168.170.2:5000` — `AppInstanceStatus` shows explicit, actively-retrying errors (`dial tcp 10.53.10.123:0->192.168.170.2:5000: i/o timeout`, "Retrying; attempt 2"). I reproduced it live just now: a `curl` from the device to the registry times out after 5s, while the identical `curl` from the SDN VM itself succeeds instantly (200 OK) — the registry is healthy, and the fault is isolated to forwarded/NATed traffic from the device through the SDN, exactly as in the prior six manifestations tonight. Broker host load is modest (10% CPU, no swap), ruling out general contention.

This is a *new* failure signature for `TestSwitchNIPortConfigRace` specifically — the ledger's only prior entries for this test (2026-11-18, and an earlier first occurrence) were a completely different, known-recurring issue: a transient port-selection/DPC-convergence race (`no port is matching label 'multiswitch-ports'`) with a too-tight test timeout, unrelated to image resolution. Tonight's RESOLVING_TAG/registry-NAT failure does not match that historical pattern for this test, but is the 7th instance of the session-wide asymmetric-NAT black-hole affecting every test in tonight's `TestSwitchNetworkInstanceSuite` run, pointing to an SDN/broker-side network-forwarding fault for this session rather than an EVE code regression.
#### TestSwitchNIDeletedWithAppsAttached

##### Failure

```
timed out after 5m0.000316301s (excluding download) waiting for app "597612d2-013e-4f4a-a96d-022db2bc661f" (app-1) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

Confirmed: the registry responds instantly (200 OK) from the SDN VM itself, but device-to-registry traffic through the NAT path times out identically to the prior failures tonight.

###### Root cause

This failure of `TestSwitchNIDeletedWithAppsAttached`/`app-1` is stuck in `RESOLVING_TAG` for the same reason as all seven earlier failures already diagnosed in this run (recorded in `live-investigation.md`): `app-1`'s content tree is actively retrying (`"Will retry in 1m0s; have retried 3 times"`) with explicit `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors on every manifest fetch attempt. I reproduced this live just now — `curl` from the device to the registry times out after 5s (exit 28), while the identical `curl` issued directly from the SDN VM succeeds instantly (200 OK) — confirming the registry is healthy and the fault is isolated to forwarded/NATed traffic from the device through the SDN, exactly matching the asymmetric-NAT black-hole signature seen in all seven prior failures tonight. `evetest broker status` shows the host at 11% CPU, no swap, 75% of RAM committed to 59 of 64 VMs — not an obvious smoking gun on its own, but consistent with the earlier assessment that this is a session-specific SDN/broker network-forwarding fault rather than host overload.

This is the eighth manifestation of the identical issue in tonight's run. Notably, this diverges from the ledger's historical pattern for this exact test (`TestSwitchNIDeletedWithAppsAttached`): prior occurrences (2026-11-15, 2026-11-17, 2026-11-23) were all a silently-wedged resolver goroutine with *no* logged retries/errors (missing `context`/timeout in the downloader). Tonight's failure instead shows active retries with real, explicit network-timeout errors — so this is not a recurrence of that known downloader bug, but rather the new, run-specific SDN/broker NAT/forwarding fault that has now affected every test in tonight's `TestSwitchNetworkInstanceSuite` run.

### TestUpgradeSuite: failure analysis

#### TestEVEUpgradeKVMtoKVM

##### Failure

```
timed out after 10m0.001048336s (excluding download) waiting for app "e6765e81-20b4-4d45-a909-c63edfe4adef" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

Live inspection shows `upgrade-test-app`'s content tree is wedged in `RESOLVING_TAG` because the EVE device cannot reach the broker-provided registry mirror at `192.168.170.2:5000` — `evetest eve app-info` shows repeated retries all failing with `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout`, and this has been true continuously since the very first manifest-fetch attempt at 01:13:22, through to now (>15 min later), so it's not a transient blip.

Packet tracing on the live SDN confirms this is a networking/infra problem, not a pillar bug: a SYN from the device to port 5000 is correctly received and NAT'd (source rewritten `172.20.20.123`→`192.168.170.15`) and leaves the SDN VM's uplink `eth1` cleanly (captured via tcpdump), but no reply ever comes back over repeated attempts. In contrast, a `curl` issued directly from the SDN VM's own root netns to the exact same destination (`192.168.170.2:5000`) succeeds instantly with `HTTP/1.1 200 OK`, proving the registry mirror itself is healthy and reachable — only *forwarded/masqueraded* traffic from the device is being silently dropped somewhere between the SDN's NAT and the registry/broker host.

This signature does not appear anywhere in `live-ledger.md`: the many prior `RESOLVING_TAG` entries there are all attributed to a *different*, previously-documented bug — a wedged downloader goroutine with no `context`/timeout on the registry HTTP call, where the resolver hangs with no error or retry logged at all. Here, by contrast, the downloader is working correctly (actively retrying every minute with a clean timeout error each time); the actual fault is an asymmetric-forwarding/firewall problem on the broker-side network path to the registry mirror, which I could not find any precedent for in the ledger.

This looks like a new, previously-unrecorded infrastructure issue (registry-mirror forwarding path broken for this device's SDN), not a recurrence of the known downloader-timeout bug and not an EVE/pillar code defect.
#### TestEVEUpgradeKVMtoKVMWithOCIDatastore

##### Failure

```
timed out after 10m0.000231974s (excluding download) waiting for app "bf18ac1b-440a-411f-a3a1-a4558c082ff6" (upgrade-test-app) on device "edge-dev" to reach RUNNING state (last state: RESOLVING_TAG)
```

##### Claude's conclusion

###### Root cause

This is the same failure as the earlier `TestEVEUpgradeKVMtoKVM` investigation in this run, just hitting the sibling `TestEVEUpgradeKVMtoKVMWithOCIDatastore` test instead. Live `app-info` shows `upgrade-test-app` wedged in `RESOLVING_TAG` with repeated, clean `dial tcp 172.20.20.123:0->192.168.170.2:5000: i/o timeout` errors on every retry (attempts logged at 01:13:24, 01:14:29, 01:14:49 UTC and still retrying) — this is an active, correctly-retrying downloader, not a silently wedged goroutine. I confirmed live that `curl` from inside the SDN's own netns to `192.168.170.2:5000/v2/` returns `HTTP 200` instantly, while the identical `curl` run over SSH *on the device itself* times out (`exit 28`, Connection timed out) — the exact same asymmetric-forwarding break (registry reachable from the SDN, but not for traffic forwarded/NAT'd from the device) documented in the earlier `TestEVEUpgradeKVMtoKVM` failure in this same run. Broker status shows the host (`pve-kratos`) at only 12% CPU and no swap use, ruling out general host overload as a contributing factor. This signature (asymmetric SDN-NAT forwarding failure to the registry mirror) does not appear anywhere in `live-ledger.md` — all prior `RESOLVING_TAG` entries there are attributed to the unrelated, previously-known wedged-downloader-goroutine bug (no `context`/timeout on the manifest HTTP call), which is not what's happening here since retries are visibly succeeding in making new attempts each minute.

This failure clearly shares the same root cause as the earlier `TestEVEUpgradeKVMtoKVM` failure already recorded in `live-investigation.md` for this run (same broken SDN forwarding path to `192.168.170.2:5000`), and is not a recurrence of the known wedged-resolver bug in the ledger — it looks like a shared infrastructure problem affecting this entire suite run rather than a per-test or pillar code defect.
#### TestEVEUpgradeKubevirtToKubevirt

##### Failure

```

Timed out after 1200.000s.
When passed a matcher, ReceiveMatcher's channel *must* receive something.
```

##### Claude's conclusion

###### Root cause

Live SSH into the paused `edge-dev` device shows k3s install stuck in a `Network is not yet ready` retry loop in `/persist/kubelog/k3s-install.log` continuously from `01:50:55` through the full 20-minute `t.Eventually(clusterUpdates, 20*time.Minute)` window in `evetest/tests/upgrade/upgrade_test.go:202` — the k3s cluster-info channel never received a passing update, which is exactly what produced the `ReceiveMatcher` timeout. The device already has a working default route/IP (`172.20.20.123`, DHCP from the controller works fine — `state:ZDEVICE_STATE_ONLINE`), but direct `curl` from inside the device to both `https://192.168.170.2:5000/v2/` (registry mirror) and `https://get.k3s.io` time out (`HTTP 000` after 8s) — traffic forwarded from the device through the SDN is not getting through, even though controller traffic (a different path) succeeds. `evetest broker status` shows the host at only 9% CPU with no swap, ruling out host overload.

This is the same asymmetric SDN-NAT forwarding failure already identified for the two earlier failures in this run (`TestEVEUpgradeKVMtoKVM`, `TestEVEUpgradeKVMtoKVMWithOCIDatastore`), where forwarded/NAT'd traffic from the device to `192.168.170.2:5000` was silently dropped while the SDN's own netns could reach it fine. Here the same broken path is blocking k3s's network-readiness check and the image pulls it needs, so the kubevirt cluster never comes up — this is very plausibly the same root cause, just manifesting as a stuck k3s install rather than a stuck content-tree resolve. It is not a recurrence of the distinct, previously-ledgered wedged-downloader-goroutine bug.

This specific signature (SDN forwarding/NAT breakage to the registry mirror blocking all three upgrade tests in one run) does not appear anywhere in `live-ledger.md`, so it looks like a fresh, run-wide infrastructure problem rather than a recurring known issue.
#### TestThreeNodesUpgrade

##### Failure

```
Timed out waiting for cluster nodes to become ready in cluster "test-cluster" (device "edge-dev3")
```

##### Claude's conclusion

###### Root cause

Live SSH into all three paused devices (`edge-dev1`, `edge-dev2`, `edge-dev3`) shows k3s install stuck in a `Network is not yet ready` retry loop in `/persist/kubelog/k3s-install.log`, continuously from ~02:48 through the time of my inspection (02:51+) — none of them ever got past this check, so the cluster never formed, matching evetest's "Timed out waiting for cluster nodes to become ready" error. `curl` from `edge-dev1` to the registry mirror `192.168.170.2:5000/v2/` times out after 8s, while the identical `curl` run from the SDN VM's own netns to the same address returns `HTTP 200` instantly — confirming traffic forwarded/NAT'd from the devices is being silently dropped while the SDN itself can reach the registry fine. `evetest broker status` shows the `pve-kratos` host at only 11% CPU with 0 swap used, ruling out host overload.

This is the same asymmetric SDN-NAT forwarding failure to `192.168.170.2:5000` already identified for `TestEVEUpgradeKubevirtToKubevirt` earlier in this same run (and for `TestEVEUpgradeKVMtoKVM`/`TestEVEUpgradeKVMtoKVMWithOCIDatastore`), not the test's previously-documented recurring causes in `live-ledger.md` (the k3s single-node-bootstrap race showing `First time for k3s install`/`Single node mode` — absent here — or the Proxmox ZFS-lock/Longhorn-engine-stall variants). This specific "all nodes stuck on network-readiness due to broken registry-mirror forwarding" signature does not appear in the ledger, so it looks like a continuation of tonight's run-wide SDN forwarding infrastructure problem rather than a recurrence of any previously known `TestThreeNodesUpgrade` bug.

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
