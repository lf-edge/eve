# evetest broker on Proxmox VE

This directory contains everything needed to run the evetest **broker** against a
[Proxmox VE](https://www.proxmox.com/en/) host, using the `proxmox` device provider.

## Prerequisites (on the Proxmox host)

Set these up on the PVE host itself before running the installer:

- A VM disk storage (default `local-lvm`) and an **import**-content storage (default
  `local`, with the `import` content type enabled) — the broker uploads EVE/SDN disk images
  there. The installer enables the `snippets` content type on `local` for you.
- The `dnsmasq` package must be installed on the PVE host (`apt-get install dnsmasq`) — it
  is PVE SDN's DHCP backend for the `evu` uplink VNet and is **not installed by default**.
  The installer checks for it and fails fast with a clear message if it's missing.
  Installing it also enables and starts the plain system-wide `dnsmasq.service`*, which
  binds the same ports PVE's own per-zone `dnsmasq@evetest.service` needs — leave it running
  and the broker VM will fail to start with `Address already in use`. Disable it once,
  right after installing the package:

  ```sh
  apt-get install -y dnsmasq
  systemctl disable --now dnsmasq
  ```

- `ifupdown2` must be installed (`apt-get install ifupdown2`) so PVE can apply new SDN
  bridges live via `ifreload`, without a reboot. Most PVE hosts have it by default.
- If you want the `evu` uplink's IPv6 subnet (on by default, `fd11:778b:03dd:2222::/64`),
  the PVE host needs a real IPv6 route to the internet: PVE auto-detects the outbound
  interface for that subnet's SNAT rule by doing a route lookup against a public IPv6
  address, and if that lookup fails, PVE silently aborts *all* local network config
  generation for the zone — not just IPv6 — so the `evu` bridge itself never gets created
  and `qm start` fails with `bridge 'evu' does not exist`. The installer detects this ahead
  of time and automatically skips the IPv6 subnet (with a warning) if the host has no IPv6
  route, so this only bites you if you pass `--uplink-ipv6-subnet` explicitly on such a
  host. If your LAN actually provides IPv6 but the PVE host isn't picking up a global
  address via SLAAC, it's likely because IPv6 forwarding is enabled on the LAN bridge (PVE
  does this for VM traffic), which makes the kernel ignore Router Advertisements by default
  (`accept_ra=1` only accepts RAs when forwarding is disabled). A plain `sysctl -w` or
  `/etc/sysctl.d/*.conf` override is *not enough*: every SDN operation (including running
  this installer) calls `pvesh set /cluster/sdn`, which reloads the network config via
  `ifreload` and, as a side effect of re-applying bridge forwarding, resets `accept_ra` back
  to its default — undoing a one-off/boot-time-only sysctl. Pin it as a `post-up` hook on
  the bridge in `/etc/network/interfaces` instead, so it's re-applied every time the
  interface comes up (boot *and* every `ifreload`), replacing `vmbr0` with your LAN bridge:

  ```sh
  cp /etc/network/interfaces /etc/network/interfaces.bak
  # Add this line inside the "iface vmbr0 inet static" block:
  #     post-up sysctl -w net.ipv6.conf.vmbr0.accept_ra=2
  # Then apply it now (it'll self-apply on every future ifreload/boot from here on):
  ifreload -a
  # Force an immediate router solicitation instead of waiting for the next periodic RA:
  sysctl -w net.ipv6.conf.vmbr0.disable_ipv6=1
  sysctl -w net.ipv6.conf.vmbr0.disable_ipv6=0
  ```

- For devices to actually reach the Internet over the `evu` uplink's IPv6 subnet (as
  opposed to just getting a DHCPv6 address and local link-local connectivity), the PVE host
  needs `net.ipv6.conf.all.forwarding=1`. PVE's SDN code sets `forwarding=1` on the specific
  interfaces it manages (`evu`, the uplink bridge), but never touches the global `all`
  setting, which is `0` by default on most Debian/PVE installs. Symptom: DHCPv6 works (the
  guest gets a real global IPv6 address and a default route via RA), and packets reach the
  `evu` bridge, but never reach the uplink interface or beyond — no firewall involved (PVE
  firewall disabled, `ip6tables`/`nftables` FORWARD chains empty), the kernel just never
  forwards them. Unlike `accept_ra` above, this is a genuinely global sysctl, not tied to a
  specific bridge's `/etc/network/interfaces` stanza, so it is *not* reset by
  `ifreload`/SDN re-apply — a plain persistent override is enough:

  ```sh
  sysctl -w net.ipv6.conf.all.forwarding=1
  echo 'net.ipv6.conf.all.forwarding=1' > /etc/sysctl.d/99-evetest-ipv6-forward.conf
  ```

- The broker reaches the QMP monitor of every device VM over **SSH to the PVE host as
  `root`**, with the same root@pam password it uses for the API. Tests use this to change
  a device's hardware at runtime, e.g. to hot-plug a USB flash drive (`CAPABILITY_QMP`).
  PVE's default sshd configuration allows it: `PermitRootLogin yes` and stream-local
  (Unix socket) forwarding enabled. If you hardened sshd, keep root password login and
  `AllowStreamLocalForwarding yes` for the broker VM. Nothing is installed on the host
  for this; each device VM merely gets a second QMP monitor at
  `/var/run/qemu-server/<vmid>.evqmp`, and PVE's own `<vmid>.qmp` is left alone.

### Quick summary (everything above, in one place)

Run on the PVE host before the installer:

```sh
apt-get install -y dnsmasq ifupdown2
systemctl disable --now dnsmasq   # frees the ports PVE's own per-zone dnsmasq needs
```

Only needed if you want the `evu` uplink's IPv6 subnet and your LAN bridge doesn't
already have working IPv6 (skip if the installer's IPv6 subnet works out of the box, or
if you're fine with it auto-skipping IPv6):

```sh
# add "post-up sysctl -w net.ipv6.conf.vmbr0.accept_ra=2" to the "iface vmbr0 inet
# static" block in /etc/network/interfaces, then:
ifreload -a
sysctl -w net.ipv6.conf.vmbr0.disable_ipv6=1 net.ipv6.conf.vmbr0.disable_ipv6=0
sysctl -w net.ipv6.conf.all.forwarding=1
echo 'net.ipv6.conf.all.forwarding=1' > /etc/sysctl.d/99-evetest-ipv6-forward.conf
```

## Install (on the Proxmox host)

```sh
ssh root@<pve-host>
wget <release-url>/evetest-broker-proxmox-installer.sh
chmod +x evetest-broker-proxmox-installer.sh
./evetest-broker-proxmox-installer.sh            # all defaults; prompts for the root@pam password
```

The installer (idempotent) installs the hookscript and cloud-init snippet, pre-provisions
the `evetest` SDN zone + `evu` uplink VNet/subnet (DHCP + SNAT), and creates & starts the
broker VM. Rerunning it reuses the existing broker VM by name (`evetest-broker`, or the name
given with `--broker-vm-name`; pass the same name on every run and with `--destroy`) instead
of creating a new one, and refuses to create a second broker VM on the host. It reuses (or,
with `--destroy`, destroys) a VM of that name only if it is tagged `evetest-broker`, so a name
that clashes with an unrelated VM fails instead of taking that VM over. If a run fails
partway through creating a brand-new VM, that VM is
automatically destroyed again so failed/interrupted runs don't leave stray VMs behind. Run
with `--help` to see all flags; common overrides:

```sh
./evetest-broker-proxmox-installer.sh \
  --storage local-lvm --import-storage local \
  --lan-bridge vmbr0 --broker-vm-ssh-pubkey /root/.ssh/id_rsa.pub \
  --broker-log-level debug --broker-max-clients 3 \
  --with-oci-registry-mirrors
```

The broker authenticates to the Proxmox API as the real `root@pam` user (not an API
token), so the installer always prompts you interactively for that account's password
(masked, never accepted as a flag, never touching shell history). The password/URL/etc.
are written into the broker VM's `/etc/evetest/broker.env`. The broker container image
tag is **baked into the installer** at assembly time from the content hash of the
evetest sources (`make version`, e.g. `lfedge/evetest-broker:27f0c790bfbf2936`); override with `--broker-image`.
Unless `--no-auto-upgrade` is passed, the broker then follows the newest published
version (see "Broker auto-upgrade" below).

### Stable LAN IP across reinstalls

By default Proxmox assigns net0 (the LAN NIC) a random MAC on VM creation, so
recreating the broker VM from scratch (e.g. after `--destroy`) usually gets it a
different DHCP lease/IP. Pass `--broker-lan-mac MAC` to pin a specific MAC address
instead, and add a matching static DHCP reservation on your network, so the broker
always comes up at the same IP. Only applies when creating a new VM (has no effect
when the installer reuses an existing one).

### Docker registry credentials

The broker uses Docker to pull EVE and evetest-SDN images. Pass `--docker-username
USER --docker-password PASS` (both required together, and optionally
`--docker-registry SERVER`, default Docker Hub) to authenticate those pulls —
useful to avoid Docker Hub's anonymous-pull rate limits.

### Broker log level

Pass `--broker-log-level LEVEL` (e.g. `debug`, `info`, `warn`, `error`) to set
`EVETEST_LOG_LEVEL` in the broker VM's `broker.env`. Omit it to leave the broker at
its own default (`info`).

### Max concurrent clients

Pass `--broker-max-clients N` to set `EVETEST_BROKER_MAX_CLIENTS`, a simple guard
against hypervisor over-provisioning: once `N` evetest clients are connected, the broker
rejects any further new `Connect` calls with an error until a session frees up. Default
is `-1` (unlimited).

### Docker image cleanup

The broker periodically removes old, unused Docker images (EVE/SDN image versions
pulled over time) so they don't fill up the VM's disk. Pass
`--docker-image-retention MINUTES` (default `10080`, 7 days) to change how long an
unused image is kept, and `--docker-disk-usage-threshold PERCENT` (default `80`) to
change the disk usage percentage at or above which the broker aggressively evicts the
oldest unused images regardless of the retention setting. Only images the broker
itself pulled or built are ever eligible for removal -- anything else on the VM (an
image currently backing any container, running or stopped, such as the broker's own
image and the OCI registry mirrors; or an image the broker never touched, e.g. one you
pulled manually for something unrelated) is never removed, no matter how old or unused
it looks.

### OCI registry mirrors

Pass `--with-oci-registry-mirrors` (and optionally `--registry-mirror-base-port`,
default `5000`) to also run pull-through cache containers on the broker VM for
`docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`, `gcr.io`, and
`mcr.microsoft.com`. Their addresses are sent to every evetest client automatically,
no manual configuration needed. If you already export one of the
`EVETEST_REGISTRY_MIRROR_*` env vars on your own evetest container, that value
wins over the broker-provided one for that registry.

### Broker auto-upgrade

By default the broker VM keeps its broker up to date with the evetest sources on
the `master` branch of `https://github.com/lf-edge/eve.git`. Every 10 minutes
`evetest-broker-auto-upgrade.timer` runs `evetest-broker-auto-upgrade.sh`, which
upgrades the broker only if all of the following hold:

- the broker is idle, checked again two minutes later, right before the restart: no
  evetest client is connected (each client keeps a connection to port `50221` open
  for its whole session), no session's devices are being torn down, and no EVE image
  upload is claimed with `evetest broker image claim-upload` (the claimer holds no
  connection while it fetches the image, which may take a while); the broker reports
  the latter two (`docker exec evetest-broker evetest-broker check-idle`), except a
  broker older than this check, for which only the connections count;
- the broker version on the branch, i.e. the content hash computed by
  `content-hash.sh` on a shallow, sparse checkout of it, differs from the running
  one;
- that version is published to the image repository of `--broker-image` (e.g.
  `lfedge/evetest-broker`), which the publish workflow does after each merge.

The new image is pulled before the broker is restarted. If it is not running and
listening within three minutes, the previous image is restored, and that version
is tried again an hour later at the earliest, at most three times in all, since the
failure may have been transient (e.g. the host short of memory). The failed
versions are recorded in `/var/lib/evetest-broker-auto-upgrade/failed-tags` as
`<tag> <attempts> <time of the last attempt>`; remove a line to let that version be
tried three more times. Pass `--auto-upgrade-repo URL` and `--auto-upgrade-branch
NAME` to follow another repository or branch, or `--no-auto-upgrade` to keep
running `--broker-image`.

The running image is set in `/etc/evetest/broker-image.env` on the broker VM, so
to switch it by hand, edit that file and run `systemctl restart evetest-broker`.
Each auto-upgrade run logs to the journal: `journalctl -u
evetest-broker-auto-upgrade`.

## Point evetest at the broker

The installer itself waits for the broker VM's LAN IP and prints the exact `export
EVETEST_BROKER_ADDRESS=...` command to run once it's ready — just copy it from the
installer's output. If you need to look it up again later (e.g. after a host reboot):

```sh
# On the proxmox host (once the guest agent is up):
apt-get install -y jq
VMID=$(qm list | awk '$2=="evetest-broker" {print $1}')   # or your --broker-vm-name
qm guest cmd "$VMID" network-get-interfaces | jq '.[] | select(.name=="eth0") | ."ip-addresses"' # LAN-facing NIC IPs

# On the test runner:
export EVETEST_BROKER_ADDRESS=<broker-VM-LAN-IP>
make evetest NAME=<TestFunctionName>
```

Ensure the broker gRPC port (`50221`) is allowed by any firewall between the evetest
container and the broker VM.

## Uninstall

```sh
./evetest-broker-proxmox-installer.sh --destroy
```

This stops and destroys the broker VM, deletes the `evetest` SDN zone and its VNets
(`evu`, and any leftover `evx*` xconnect VNets), clears the zone's DHCP lease database
(a stale, never-expiring lease left behind by a destroyed VM would otherwise block that
same address from being reassigned on the next install), and removes the installed
snippets. It is best-effort. The downloaded Ubuntu cloud image is left in place.

## GitHub Actions self-hosted runners

`gh-runner-installer.sh` creates (or destroys) a GitHub Actions self-hosted runner VM
on the same Proxmox host, for use with evetest in distributed mode against the broker
above. Unlike the broker VM it is single-homed (LAN bridge only) and does not touch
the `evetest` SDN zone.

```sh
./gh-runner-installer.sh \
  --name ci1 --gh-username <github-user> --gh-pat <pat> \
  --ssh-pubkey /root/.ssh/id_rsa.pub
```

It fetches a runner registration token from the GitHub API and registers the VM
against `<gh-username>/eve`, installs Docker/git/make, and creates a Linux user named
after `--gh-username` (key-only SSH via `--ssh-pubkey`, passwordless sudo). The
runner's GitHub label defaults to its VM name (unique per runner) but can be set with
`--gh-label` (comma-separated, or repeat the flag, for several labels) -- pass the same
label to multiple runners so a workflow's `runs-on` can pick any free one of them. CI
uses two labels: `evetest-runner` (can run every suite) and `evetest-runner-light` (can
run only the suites not tagged `evetest.TagHeavyTest`). Register a strong host's runners
with `--gh-label evetest-runner,evetest-runner-light` and a weak host's with
`--gh-label evetest-runner-light`. If a host has many light runners but very few
full-size ones, consider registering the full-size runners with
`--gh-label evetest-runner` only, so they are kept for heavy suites and never take
light work. The runner process picks up `EVETEST_BROKER_ADDRESS` (defaulting to the
LAN IP of the broker VM installed above, found by its `evetest-broker` tag, if one is
running on this host), `EVETEST_COLLECT_ARTIFACTS=/home/<gh-username>/artifacts`,
`EVETEST_SUITE_MAX_FAILURES=-1` and `EVETEST_LOG_LEVEL=debug`. Run with `--help` to
see all flags, including VM shape (`--vm-memory`, `--vm-disk`, `--vm-cores`,
`--storage`, `--import-storage`, `--lan-bridge`, `--lan-mac`) and registry credentials
for its own docker pulls (`--docker-username`/`--docker-password`).

If you cannot get a PAT with Administration permission on the repository, someone who
can administer it may instead generate a registration token (Settings > Actions >
Runners > New self-hosted runner, or `POST /repos/<owner>/eve/actions/runners/registration-token`)
and pass it with `--registration-token TOKEN` in place of `--gh-pat`. The token is valid
for about an hour, so install the runner right after it is generated.

Tear it down (unregisters the runner from GitHub, then destroys the VM; without
`--gh-pat` the VM is destroyed but the runner must be removed from GitHub manually):

```sh
./gh-runner-installer.sh --destroy --name ci1 --gh-username <github-user> --gh-pat <pat>
```

## Architecture

Background on how the pieces fit together -- useful for troubleshooting or modifying
the installer, but not required just to get a broker running.

### How it fits together

The broker runs **inside a VM on the Proxmox host** and is **dual-homed**:

- `net0` on the external **LAN bridge** (e.g. `vmbr0`) — the broker's gRPC (`:50221`) is
  reachable here by evetest containers.
- `net1` on the **SDN uplink VNet** (`evu`) — lets the broker reach the SDN VMs' gRPC for
  `ConnectTunnelToSDN` (the only broker→SDN-VM connection; everything else goes through the
  Proxmox API, except for the QMP monitors below).
- **SSH to the PVE host as `root`** (same password as the API), used for one thing only: to
  reach the device VMs' own QMP monitors (`/var/run/qemu-server/<vmid>.evqmp`, added
  through the `args` option next to PVE's own monitor) for tests that hot-plug hardware.
  sshd connects to the Unix socket on the broker's behalf (OpenSSH stream-local
  forwarding), so no relay or other component runs on the host.

This keeps the hypervisor clean (no Docker or broker on the PVE host itself). The one
thing the broker cannot do from inside a VM is the host-level xconnect L2-forwarding tweaks
(LACP / EAPOL / LLDP / ARP), so those are applied by a **Proxmox hookscript**
(`evetest-hook.pl`) installed on the host and attached to every VM the broker creates; it
runs on `post-start` and enables forwarding on the `evx*` xconnect bridges. On `post-stop`
it also cleans up any stale DHCP leases the VM held on the `evu` network, so a later VM
reusing the same address doesn't collide with an old, not-yet-expired lease. On
`pre-start` it removes tap devices that a previous, killed QEMU process of the same VM ID
left behind, which would otherwise make the VM fail to start.

A second hookscript, `evetest-oom-hook.pl`, sets the QEMU process's `oom_score_adj` on
`post-start`, so that when the host runs out of RAM the kernel kills VMs in this order:
test VMs created by the broker first (`+500`), then GitHub runner VMs (`-500`, tag
`evetest-runner`), and the broker VM last (`-900`, tag `evetest-broker`). The broker and
runner installers attach it directly to their VMs and set the tag (the runner installer needs
the broker installer to have run on the host first). A VM has only one hookscript, so for
broker-created test VMs `evetest-hook.pl` runs it.

### Files

- `evetest-hook.pl` — the host hookscript (installed to `/var/lib/vz/snippets/`).
- `evetest-oom-hook.pl` — the OOM-priority hookscript (same directory).
- `broker-cloudinit.yaml` — cloud-init user-data template for the broker VM (installs
  Docker, runs the broker container with host networking).
- `broker-auto-upgrade.sh` — upgrades the broker container while no tests run; see
  "Broker auto-upgrade" above.
- `installer.sh.tmpl` — installer template. `make proxmox-broker-installer` assembles it
  with the files above into the self-contained
  `evetest-broker-proxmox-installer.sh`.
- `gh-runner-installer.sh` — self-contained installer (no assembly step) for a GitHub
  Actions self-hosted runner VM; see "GitHub Actions self-hosted runners" above.

### Networking details

The installer creates a **single** uplink VNet and attaches the broker VM to it, so it can
reach every SDN VM over that one uplink:

- `net0` — external LAN bridge, DHCP. Provides the broker VM's **default route** (Internet
  for the Docker pull, and replies to test clients).
- `net1` — `evu` (the uplink), **static** `<subnet>.2/…`, no gateway.

The uplink NIC uses a static address with no gateway on purpose: it is on-link to the SDN
subnet, so it doesn't compete for the default route. Every SDN VM is placed on `evu` by the
broker and gets its address from that subnet's DHCP (which starts at `.3`, leaving `.2` for
the broker VM). `evu` also gets an **IPv6** subnet (internal ULA, independent of external
LAN IPv6) whenever `--uplink-ipv6-subnet` is non-empty (the default), so SDN VMs are
dual-stack — unless the PVE host has no IPv6 route to the Internet, in which case the
installer auto-skips it (see Prerequisites).

The `evetest` SDN zone and the `evu` uplink VNet + subnets are **fully owned by
the installer** — the broker provider never creates or deletes them (that would break the
always-running broker VM). The broker only creates/removes the per-test `evx*`
**xconnect** VNets (virtual crossover cables between EVE and SDN VMs).
