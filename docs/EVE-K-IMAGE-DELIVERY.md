# EVE-K Container Image Delivery and EROFS

When EVE is built for Kubernetes (`HV=k`), a node needs a set of control-plane
container images — KubeVirt, CDI, Longhorn, Multus, kube-vip, the descheduler,
and k3s's own pods — before it can run anything. Fetching them from a public
registry on first boot is slow, and impossible on a network that cannot reach
one. This document explains how EVE ships them inside its own image instead, why
they are stored as EROFS, and what that means for a device upgraded from a
release that did neither. A `k3s.version` override runs another k3s, whose own
pods may need other tags: kubelet pulls those.

Everything here applies to `HV=k` builds only.

## Three changes, kept apart

They fail and are debugged differently, so it is worth not conflating them:

1. **The images ship with EVE.** The build produces an OCI layout of everything
   `kube-init` needs and places it in the rootfs.
2. **Their layers are pre-converted to EROFS at build time**, so the device
   never runs `mkfs.erofs` for them.
3. **The k3s CRI snapshotter is `erofs`**, which is what makes those pre-built
   layers usable as-is.

The first two remove work from first boot. The third is the only one with
consequences for a device that already exists.

## Why EROFS rather than an unpacked tree

The `overlayfs` snapshotter stores a layer as a directory tree, so creating one
means untarring thousands of small files onto `/persist`. With `dirsync` on a
single dom0 vCPU that `fsync` storm was the dominant cost of first boot.

An EROFS layer is one file, written sequentially once and then mounted. It is
also smaller — measured across several images, roughly **0.55x** the space of
the same content unpacked as allocated blocks.

## Copies and links

`kube-init` registers the shipped payload into containerd as links: each
content-store blob and each snapshot's layer file is a symlink into the
read-only rootfs. Registration therefore needs no space on `/persist`, and a
fresh install converts none of the payload.

A link resolves only while the running release ships its blob. An upgrade that
bumps a component boots a rootfs without the old version, while the cluster
runs that version until the component update pass applies the new release's
components. So before every planned reboot `kube-init` turns the links into
copies on `/persist`, and once the cluster runs this build's components it
deletes the copies they replaced. `/persist` holds one copy of the payload's
system images, and two versions of one only while a container still uses the
old one: 2.9 GB for the 28 amd64 images, the size of the payload's blobs. A
layer that containerd had to unpack itself is stored twice (see "Links that are
not copied").

The payload's layers are compressed with lz4hc for that copy, since nothing
else compresses them on `/persist`. They cost more of the xz-compressed rootfs
than uncompressed layers would: measured over the 28 images, 1.809 GB against
1.481 GB. The build is reproducible (`mkfs.erofs -T0 --mkfs-time`: a fixed
build time, the files' own modification times kept), so an image that did not
change has the same digests in the next release, which finds it copied already.

### Before a reboot

nodeagent asks `kube-init` to prepare the node before every planned reboot or
power-off: device operations, EVE updates, a forced fallback, the update retry
counter and nodeagent's own reboots. Once the apps are halted, it sends
`prepare-reboot` on `kube-init`'s control socket (`k3s-sctl prepare-reboot`
sends the same) and waits up to 10 minutes. A failure or a timeout is logged,
and the reboot goes ahead. Halting the apps alone, with EVE staying up, does not
ask.

`kube-init` then:

1. Moves to the `PREPARING_REBOOT` state from any state but `SHUTTING_DOWN`
   (there it replies `ERR: shutting down`), cancels that state's work and
   waits up to 2 minutes for it to return: a registration may still be writing
   links, and a state's work may still start or stop k3s. If work is still
   running then, it leaves everything as it is, and the reply names that work.
2. If the cluster runs exactly this build's components (the version the
   component pass recorded is this build's), deletes the superseded copies
   (see below) if they are still there.
3. Stops k3s. containerd is EVE's, not k3s's, and keeps serving.
4. Under the same condition, turns every content-store blob and snapshot layer
   file that still links into the payload into a regular file on `/persist`,
   in three steps: the configs and layers, then the snapshots' layer files,
   then the manifests, each manifest only once its image's config, layers and
   layer files are regular files. Each file is written beside its link and
   renamed over it. A snapshot's layer file becomes a hard link to its
   content-store blob, so a layer is stored once. Temporary files that an
   interrupted copy left are deleted first.

When the cluster does not run this build's components, `kube-init` only stops
k3s. While the component pass is pending, the cluster may still run the
previous versions, kept on `/persist`. After a forced fallback to an older
release, it runs the newer release's components, whose copies registration
kept. The witness has no images and only stops k3s, and so does a node of a
`CLUSTER_TYPE_K3S_BASE` cluster, which runs no component pass. The reply then
reads `OK: copy skipped:` and the reason.

The copy refuses to start unless 512 MiB plus 5% of `/persist` stay free after
it, since kubelet evicts pods below 5% (see "Running out of space"). Nothing is
copied then, the reply reports the error, the reboot goes ahead and the node
boots with links. If the superseded copies cannot be deleted, nothing is copied
either; superseded images that a container still uses are kept, and the copy
goes ahead. A reboot in the middle of the copy leaves every file whole, either
the link or the complete copy, and since the manifests come last, an image
whose manifest is a regular file is copied whole. If the node boots the same
release, the next preparation copies the rest; if it boots another one, the
images whose manifests still link are handled as described under "Links that
are not copied".

Once it has answered, `kube-init` starts nothing again, k3s included: the node
reboots next. The one exception is a withdrawal from a cluster to a single node:
one that arrived before the reply runs once the reply is out, one that arrives
after it runs at once. Another request gets the same reply, without a second
copy. `stop` and SIGTERM still shut `kube-init` down; a SIGTERM while k3s stops
also keeps the copy from starting.

### Superseded copies

Registration deletes the records of an older payload that the running one does
not ship, unless the image's manifest is a regular file: that image is a whole
copy a previous release made, and the cluster runs it until the component pass
replaces it. On a `CLUSTER_TYPE_K3S_BASE` cluster, which never copies, it keeps
none of them.

Once the component pass has recorded this build's version, `kube-init`, in the
`RUNNING` state, deletes the records of the system images this payload
superseded: every record labelled `eve.lfedge.org/kube-images=payload` whose
name the payload does not register, and every other record in the repository
of a payload name, such as the versions a 17.x release pulled and the migration
converted. A garbage collection pass then frees their copies. An image that a
container in containerd's `k8s.io` namespace still uses, by name or by image ID
as kubelet's image garbage collection counts it, is kept: KubeVirt, for one,
keeps a running VM's old `virt-launcher` until the VM restarts or migrates.
This runs once per `kube-init` process, again at the next health check after an
error, and every 10 minutes while containers use superseded images. A
preparation for a reboot copies even when some were kept: the apps are halted
by then, so that is rare. EVE app images, and images in any other repository,
are never superseded.

containerd's CRI keeps one more record per image, named by its image ID
(`sha256:<config digest>`), and that record alone would keep the image's
content. So when a name goes, whether deleted here, deleted by registration, or
moved by registration to a new image, the ID record of the image it named goes
too, unless another record still names that image.

### Links that are not copied

A reboot that skips the preparation, such as one caused by a power loss or a
crash, keeps the links, and so does a copy that is skipped or fails. After an
upgrade to a release whose payload replaces or drops such an image, its links
dangle, and containerd could not remove its snapshots: before it removes a
snapshot, the erofs snapshotter opens its layer file, and a garbage collection
pass stops at the first removal that fails, so no unused EROFS snapshot after it
would ever be removed. Before it registers the payload, `kube-init` therefore
replaces every link into the payload that no longer resolves with an empty file,
and logs how many it replaced. Registration then deletes the old payload's
image records that were not copied, and the garbage collection removes their
snapshots. A pod that still runs such a version pulls it from its registry.

Placement can fail, for example under a containerd that describes a snapshot's
mounts in a form `kube-init` does not know, which a newer `k3s.version` can
bring. The image is then unpacked by containerd, which writes each layer onto
`/persist`; likewise a content-store blob is copied when it cannot be linked.
Those files are on `/persist` already, and the preparation leaves them as they
are. A manifest is never copied this way: a copied manifest tells a later
release that the whole image is on `/persist`, so an image whose manifest
cannot be linked is not registered. The content-store blob of an unpacked layer still links into the payload,
though, and the preparation copies it, so such a layer is stored twice.

### The external-boot-image

One image is not in the payload: the external-boot-image, which holds the
kernel and initrd of the running rootfs. KubeVirt boots a container app that
runs as a VM (any mode but `NOHYPER`) from it, and no other app uses it.
`kube-init` builds it on the device once per release and imports it without
unpacking it. CRI unpacks its 17 MB into EROFS when the first such app starts.

## Bumping a pre-packaged image

The payload is the list of image references in
`pkg/kube-images/upstream-images.list`, each pinned to a digest
(`repo:tag@sha256:…`). Nobody edits it by hand:
`tools/kube-images-catalog-gen.py` derives it from the files that already set
the version the cluster deploys.

| Component | Version set in |
| --- | --- |
| KubeVirt (5 images) | the virt-operator tag in `pkg/kube/kubevirt-operator.yaml`, and `versions.KubeVirt` |
| CDI (7) | `versions.CDI` |
| Longhorn, its CSI sidecars and support-bundle-kit (13) | `versions.Longhorn`, which names the `pkg/kube/lh-cfg-vX.Y.Z.yaml` the images are read from |
| Multus (1) | `pkg/kube/multus-daemonset.yaml`, and `versions.Multus` |
| kube-vip (2) | `pkg/kube/kubevip-ds.yaml`, `pkg/kube/kubevip-sa.yaml` |
| descheduler (1) | the `deschedulerImage` const in `pkg/pillar/kubeapi/descheduler.go`, the image pillar's descheduler Job runs |
| k3s's own pods: CoreDNS, local-path-provisioner and its busybox helper, metrics-server, the pod sandbox (5) | `versions.K3s`, which names `pkg/kube-images/k3s-images-<version>.txt`, the list the k3s release publishes, less the components `pkg/kube/config.yaml` disables; the sandbox image is the one `pkg/kube/config-k3s.toml` gives the user containerd |

`versions.*` are the constants in `pkg/kube/kube-init/versions/versions.go`.
To bump a component:

1. Change its version where it is set (both places for KubeVirt and Multus).
   For k3s, also add the release's `k3s-images.txt` as
   `pkg/kube-images/k3s-images-<version>.txt`; the catalog fails without it.
2. For KubeVirt, CDI and Longhorn, add the new version's manifests that the
   kube container ships, as upstream publishes them
   (`pkg/kube/kubevirt-cr-<version>.yaml`, `cdi-operator-<version>.yaml`,
   `cdi-cr-<version>.yaml`, `lh-uninstall-<version>.yaml`), with their `COPY`
   lines in `pkg/kube/Dockerfile`. `TestShippedManifests` fails without them.
3. Run `make kube-images-catalog-pin`. It re-derives the list, keeps the
   recorded digest of every reference that did not change, and resolves a
   digest for each new tag with `skopeo`, so it needs the network.
4. Commit the list with the version change. The list is a file of
   `pkg/kube-images`, so the package's tag changes and the next `make pkgs`
   builds the new payload.

Builds read the committed list and never regenerate it. If the list is not
updated, the build ships the old images, `kube-init` deploys the new version,
and the node pulls its images from public registries at first boot. `make test` runs `kube-images-catalog-check`, which re-derives the list
offline and fails when it differs from the committed one, so CI catches that.

## Upgrading a device that already has overlayfs snapshots

A device upgraded from a release that used the overlayfs snapshotter (17.x) has
every image unpacked as overlayfs snapshots, which the erofs snapshotter cannot
use. `kube-init` converts them itself, once, before k3s starts, so that no pod
ever triggers a conversion. It does so only after EVE has committed the update.

A node converted from EVE-kvm that runs container apps is in the same position:
EVE-kvm unpacked them into overlayfs too, in the `eve-user-apps` namespace.

### Waiting for the update commit

Until EVE commits an update, it can still fall back to the release the update
replaced. The new release runs under test for `timer.test.baseimage.update`
(600 s by default, 30 s at least), and nodeagent checks only that the device
reaches the controller. A failed test, a crash or any reboot in that window
boots the old release. That release must find `/persist` as it left it: its
overlayfs snapshots, its image records and their names, and its k3s state.

So nothing changes before the commit:

- After it starts the user containerd, `kube-init` enters the `WAITING_COMMIT`
  state, between `STARTING_CTRD` and `CONFIGURING`.
- If the running partition is not committed, `kube-init` checks, without
  changing anything, whether an overlayfs snapshot is left in the `k8s.io` or
  `eve-user-apps` namespace. If one is, it holds there: nothing is pinned,
  registered, deleted or converted, and k3s does not start.
- The partition counts as committed once pillar's `ZbootStatus` reports it
  `active`. Before the first report it counts as not committed.
- A check that cannot be read counts as a snapshot left.
- If the user containerd exits during the hold, `kube-init` starts it again
  through `STARTING_CTRD` and holds again. Pillar's baseosmgr waits for that
  containerd before it handles the commit.
- The join watchdog counts no stall while `kube-init` holds, because a reboot
  then would be a fallback.
- Once EVE commits the partition, the same boot goes on: `CONFIGURING`, then
  `IMPORTING`, which migrates the images and registers the payload, then k3s.
  `IMPORTING` checks again first, and goes back to `WAITING_COMMIT` if it
  still has to hold.

The migration itself also runs only on a committed partition. An uncommitted
boot with no overlayfs snapshot left does not hold: `IMPORTING` skips the
migration, logs `migration skipped: the running partition is not committed`,
and registers the payload. The next committed boot runs the migration. This
covers what an earlier migration left behind, and a node converted from
EVE-kvm that runs only VMs: EVE-kvm needs its records in `eve-user-apps` after
a fallback.

Cluster-mode transitions wait for the commit too. While the running partition
is not committed, `kube-init` does not switch between single-node and cluster
mode, in any update test window. Both directions change the cluster-mode
marker, and a 17.x release that falls back onto a marker with no transition
run crash-loops. When the commit comes, `kube-init` decides again from the
current cluster configuration.

### What the wait costs

Only an upgrade from a release that unpacked images into overlayfs waits: from
EVE-K 17.x, and the conversion from EVE-kvm of a node that runs container apps.
An EROFS-to-EROFS upgrade, a fresh install and an ordinary reboot never wait:
they find no overlayfs snapshot, or a committed partition. The witness has no
user containerd and never waits.

On that one upgrade, the node's EVE-K apps are down for the whole test window
(10 minutes by default), plus the migration, which took about 30 s in the
upgrade tests.

On a cluster, the upgraded node is gone for that long, and two timers run out:

- Longhorn's `replica-replenishment-wait-interval` (600 s): when the node comes
  back, Longhorn rebuilds its replicas in full instead of syncing them.
- Kubernetes' toleration for a node that is not ready (300 s by default): the
  node's pods are rescheduled on the other nodes.

For a cluster upgrade from 17.x, lower `timer.test.baseimage.update` before the
upgrade (30 s is the minimum), and set it back after the upgrade.

### The first boot

The migration runs in the `IMPORTING` state, once the partition is committed:
after an upgrade from 17.x, in the upgrade boot itself, when the wait ends. The
states run in the order `STARTING_CTRD`, `WAITING_COMMIT`, `CONFIGURING`,
`IMPORTING`, `STARTING_K3S`, `WAIT_K3S_READY`. `IMPORTING` runs
`images.Prepare`: the migration first, then the registration of the payload.
containerd is already running with `snapshotter = "erofs"`; k3s is not.

If the user containerd is not running, `IMPORTING` goes back to
`STARTING_CTRD`, which starts it again, then returns through `WAITING_COMMIT`
and `CONFIGURING`.

1. The migration looks for work: an overlayfs snapshot left in the `k8s.io`
   or `eve-user-apps` namespace, an image whose config still carries
   containerd's overlayfs unpack label, a record left in `eve-user-apps`, or an
   EVE app image that is not pinned yet. With none of these it does nothing,
   which is every later boot.
2. It drops the overlayfs records of the system images the payload supersedes.
3. It pins the EVE app images (see "Pinning" below).
4. On a node converted from EVE-kvm, it deletes the container and image records
   left in the `eve-user-apps` namespace, once pillar has copied them into
   `k8s.io`: pillar's upgradeconverter then writes
   `/persist/vault/containerd/.eve-namespace-port-done`. Until then those
   records are the only ones that keep the EVE-kvm blobs, so they stay, and the
   next boot tries again.
5. It removes every overlayfs snapshot, in both namespaces, and runs a
   synchronous garbage collection pass. Something may hold a snapshot only for a
   moment, with a child created while the sweep runs that the garbage collection
   then removes, so if the sweep left any, it sweeps and collects once more. If
   a walk after that still finds an overlayfs snapshot, or a garbage collection
   failed, no image is converted on this boot: each snapshot left is logged with
   the error its own removal got, and the next boot tries again.
6. It converts each remaining image to EROFS, one at a time, from the compressed
   layers already in containerd's content store (see below). Nothing is
   downloaded. Each layer is synced to disk before containerd commits its
   snapshot (neither `mkfs.erofs` nor containerd's EROFS differ syncs it), so a
   power loss never leaves a committed layer incomplete. After each image it
   syncs the filesystem again, and only then clears the image's overlayfs label.
   A power loss in the middle, or an image that failed to convert, is picked up
   by the next boot.
7. `ImportAll` registers the payload as links (see "Copies and links") and
   removes the records of an older payload that the running one does not ship
   (they carry the label `eve.lfedge.org/kube-images=payload`), except the
   images a previous release copied, which go once the component pass has
   applied this build's components.
8. With KubeVirt enabled, `ImportAll` builds the external-boot-image for the
   running release unless it exists, imports it pinned, points `:latest` at
   it, and removes the tags of other releases. A failed build is logged as a
   warning, and the monitor retries it.
9. k3s starts. Its pods use EROFS by default, so the system pods restart on EROFS
   by themselves.

The migration ends with one log line:
`migrate: dropped=%d removed=%d freed=%d converted=%d failed=%d elapsed=%s`.

An image that fails to convert keeps its record. containerd converts it when a
container needs it, which is the path described under "Why not leave it to
CRI" below.

### Delete first, then convert

The migration deletes every overlayfs snapshot before it converts any image.
Images share base layers, and containerd does not remove a snapshot another one
sits on, so deleting image by image would free only the top layers while each
EROFS copy contains its base. With everything deleted first, the total EROFS
size is at most the total overlayfs size it replaces. Measured on a device with
ext4: `nginx:1.27` is 198.2 MiB as overlayfs and 109.6 MiB as EROFS (0.553x),
`evetest-ubuntu-ctr:1.0` about 150 MiB and 85 MiB (0.57x). On a compressed ZFS
`/persist` the overlayfs tree is already compressed, so the margin is smaller;
this is not measured yet.

A conversion writes only the EROFS copy. containerd's EROFS differ runs
`mkfs.erofs --mem-stream`, which compresses a layer through a memory arena,
256 MiB by default, where a stock `mkfs.erofs --tar=f` first spools the layer's
uncompressed file data to disk and reads it back. The arena is charged to the
kube container's memory cgroup, and one layer converts at a time. So at its
peak the migration uses what the device held before the upgrade. It logs the
free space of `/persist` before the first conversion.

### What is dropped, what is converted

- **Only a name the payload re-registers is dropped.** An overlayfs record is
  dropped when its name is one the payload registers again, together with the
  digest names CRI added for the same target (`name@sha256:...` and
  `sha256:<config>`), and any tag of the external-boot-image, which `kube-init`
  builds on the device. Registration and that build then create the current
  ones.
- **Everything else is converted and kept**, once per image target. That
  includes versions of a system image that the payload no longer ships: a 17.x
  node has CDI v1.57.1, the payload v1.66.1, and a cluster that has not
  upgraded its components still runs the old one. Once the component pass has
  applied this build's components, `kube-init` deletes them (see "Superseded
  copies").
- **`update-component` is unchanged.** Because the older versions are converted
  and kept, its wait for the old version still completes.
- **EVE-kvm leftovers go.** A node converted from EVE-kvm still has that
  release's images and containers in the `eve-user-apps` namespace. The
  migration deletes them once pillar has copied their records into `k8s.io`,
  and their overlayfs snapshots go with the sweep. Like the rest of the
  migration, this waits for the commit: until then EVE-kvm is the fallback and
  needs them.
- **Pillar follows the default snapshotter.** Pillar's own unpack of a container
  image volume used a fixed overlayfs; under `HV=k` it now uses `erofs`, so an
  app image is not kept twice. The PVC that pillar fills from it is not touched.
  Pillar's disk usage walk stays on one filesystem, so the EROFS layers mounted
  under `/persist/vault/containerd` are not counted twice.

### Pinning

The payload records, the external-boot-image and the app image records of
pillar (the ones labelled `eve-downloaded=true`) carry the label
`io.cri-containerd.pinned=pinned`, so kubelet's image garbage collection never
deletes them. The external-boot-image is pinned when it is imported, and its
`:latest` tag gets the pin with the rest of its labels. Pillar still deletes an
app image itself when the app goes. App image records that a 17.x pillar created
have no pin; the migration pins them, and an unpinned one also opens the
migration's gate. Images that kubelet pulls itself (ZKS workloads) are not
pinned and stay kubelet's to collect.

### Requirements

- **The kernel must have EROFS.** The arm64 EVE-K kernels do not enable it yet,
  so arm64 EVE-K waits for them.
- **containerd 2.1 or later.** The EROFS store needs containerd 2.1.
  `k3s.version` cannot go below v1.34.2, which bundles containerd 2.1.5: it
  refuses versions older than the first k3s the node ran, and every EVE-K node
  started on v1.34.2 or later.

### Rollback to 17.x

What comes back depends on when the fallback happens.

**During the update test window.** EVE's own fallback, after a failed test, a
crash or a reboot, finds 17.x untouched. `kube-init` held before it changed
anything, so the overlayfs snapshots, the image records and their names, and
the k3s state are as 17.x left them. Everything comes back, the control plane
included.

**After the commit.** Only an operator can force a fallback then
(`force.fallback.counter`). It lands on converted state:

- **App and ZKS images come back.** The conversion replaces only snapshots; the
  image records and the layer blobs stay in the content store. 17.x defaults to
  overlayfs, finds no overlayfs snapshot, and CRI rebuilds it from the blobs at
  container start. The first start of each app is slow, and the EROFS copies stay
  on disk because 17.x does not know to remove them. On a nearly full disk this
  is the path described under "Why not leave it to CRI". A layer too large to
  unpack within kubelet's runtime request timeout (2 minutes by default) never
  finishes there: `crictl pull <image>` in the kube container unpacks it
  without that deadline.
- **The control plane does not come back.** Its image names point at the
  payload's EROFS-only images, whether their blobs are links into the other
  rootfs or copies on `/persist`, and 17.x's import only checks that a name
  exists.
- **What stops with it:** Longhorn, so every app with a volume (volumes are
  Longhorn PVCs), and every VM app, whose virt-launcher pod runs the payload's
  virt-launcher image. NOHYPER apps without volumes keep running.
- **Recovery:** upgrade again. The registration repairs the names. It removes
  the records of another release's payload then, or, for the images that
  release copied, once the component pass has applied the new release's
  components. 17.x has unpacked into overlayfs again by then, so that upgrade
  waits for the commit too.

### Why not leave it to CRI

The migration exists because the alternative is worse. Left alone, containerd's
CRI plugin handles an image that has no snapshot for the configured snapshotter
by unpacking it again when a container is created, reading only from the local
content store. Nothing fails, but three properties matter when a first pod start
looks like a hang:

- the conversion happens **inside container creation**, under kubelet's
  timeouts, with no progress reporting;
- there is **no duplication suppressor**, so concurrent pods sharing an image
  can each start their own conversion;
- it depends on the compressed layers still being present, i.e. on containerd
  not being configured to discard unpacked layers.

kubelet cannot help: the CRI image store records no snapshotter, so an image it
considers present is never re-pulled, and this fallback is the only path. The
copy is made while the overlayfs one still exists, so the peak is about 1.55x
the image.

### Running out of space

The failure mode is **not** a disk-full error during conversion — kubelet's
eviction manager fires first, at a hard floor of **5% of `/persist`**. A
conversion must fit *above* that floor, not merely fit on the disk. Below it,
pods are evicted with an explicit ephemeral-storage reason, and the node stays
tainted for kubelet's eviction-pressure transition period (5 minutes by
default) after the condition clears. Whether the app then comes back depends on
whether its image survived — see below.

### Disk pressure destroys app images permanently

Eviction is not the worst of it. Before evicting, kubelet garbage-collects
container images it considers unused, to free the space itself. On an ordinary
Kubernetes node that is harmless — the image is pulled again next time.

On EVE it is not. Pillar imports app images straight into containerd and sets
`imagePullPolicy: Never`, because there is no registry for the node to pull
from: the image arrived through the EVE datastore. Once kubelet deletes it, the
app cannot start again and nothing on the device can recover it. The pod sits in
`ErrImageNeverPull` indefinitely, and returning the disk space does not help.

Observed on a device driven below the threshold: kubelet logged
`"Removing image to free bytes"` for several images, after which *both* deployed
apps — including one that had been running happily — were stuck in
`ErrImageNeverPull` and stayed there.

The finding is closed by keeping EVE's images out of kubelet's reach. The
payload, the external-boot-image and EVE app image records are pinned (see
"Pinning" above), so kubelet's image GC does not delete them, including the app
images a 17.x pillar created, which the migration pins. ZKS images that kubelet
pulls stay kubelet's to collect.

## Two kinds of "container app"

Anyone testing or debugging this needs the distinction, because only one kind
has its image go near the snapshotter. An app with `VirtualizationMode=NOHYPER`
becomes a plain Kubernetes pod whose image CRI resolves through the configured
snapshotter. Anything else becomes a KubeVirt VM whose image pillar converts to
a qcow2 and rolls into a PVC, so the app's image never reaches the CRI
snapshotter. The VM boots from the external-boot-image, which does.

A pod-backed app still pays for the PVC path as well.

## Measuring

One trap makes naive measurement wrong by about a factor of two: an EROFS
snapshot directory contains both the layer image and the mountpoint where that
image is mounted, so a disk-usage walk that crosses into the mount counts the
compressed image *and* its decompressed contents. Keep the walk on one
filesystem, or sum the layer files directly. Pillar's disk usage walk
(`SizeFromDir` in `pkg/pillar/diskmetrics`) stays on one filesystem, like
`du -x`, and under EVE-K counts a file with several hard links once. A layer
file that is a symlink links into the running release's payload. A regular one
is either a copy made before a reboot, which is a hard link to its
content-store blob, so count each inode once, or a layer written on the device.

## Known limitations

- **The upgrade from 17.x keeps the node's apps down for the update test
  window.** `kube-init` waits for the commit before it moves anything. On a
  cluster, a long window also rebuilds the node's Longhorn replicas in full (see
  "What the wait costs").
- **Native Kubernetes (ZKS) workloads are untested.** The migration converts
  their images with all the others, but no test deploys a ZKS workload across an
  upgrade.
- **A conversion performed by CRI is invisible.** After the migration it happens
  only for an image whose conversion failed (the `failed=` count of the `migrate:`
  line), and once per release for the external-boot-image, which is small, when
  the first container app that runs as a VM starts. It runs inside container
  creation, so a slow first pod start cannot be distinguished from a hang.
- **ZKS images are not pinned.** kubelet pulls them and collects them under disk
  pressure, as on any Kubernetes node. The payload, the external-boot-image and
  EVE app images are pinned (see above).
- **An upgrade keeps the versions the cluster runs only if the reboot into it
  copied them.** If that copy fails (not enough space on `/persist`, work that
  did not stop, superseded copies that could not be deleted) or a power loss
  cuts it short, the images it did not copy whole keep links, which dangle once
  the new release boots, as described under "Links that are not copied".
- **A release's new images are copied only once the cluster runs them.** A
  preparation copies nothing while the component pass is pending, when the
  cluster runs components newer than this build, on the witness, or without
  enough space. Until a later reboot copies them, the images this release
  brought stay links: if the node boots another release first (an update or a
  fallback), the components already at this release's versions find no images
  there, and kubelet pulls them.
- **A `CLUSTER_TYPE_K3S_BASE` cluster keeps links.** It runs no component
  update pass, so its nodes do not record a new build's version: a preparation
  never copies the system images, `kube-init` never deletes superseded ones in
  `RUNNING`, and registration keeps no previous release's images as copies.

## See also

- [EVE HV=k](EVE-K.md) — modes, k3s configuration, upgrades.
- `evetest/tests/upgrade/` — `TestSnapshotterUpgrade` covers a native
  container app (NOHYPER), a VM app as a control, a forced rollback, an
  out-of-space run, a rollback followed by an upgrade again, and a fallback
  during the update test window. Each run that commits the upgrade also checks
  that `kube-init` held, saw the commit, and only then migrated.
