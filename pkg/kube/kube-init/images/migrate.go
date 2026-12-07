// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	"golang.org/x/sys/unix"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

// overlayfsSnapshotter is the snapshotter every image lived in before
// EVE-K switched to EROFS.
const overlayfsSnapshotter = "overlayfs"

// eveUserAppsNamespace is EVE-kvm's namespace in the same containerd root.
// Converting a node to EVE-K copies its image and content records into
// k8s.io (pillar's upgradeconverter) and deletes nothing, so its images,
// containers and overlayfs snapshots stay behind, used by nothing, and its
// image records keep every kvm-era blob alive.
const eveUserAppsNamespace = "eve-user-apps"

// namespacePortSentinel is written by pillar's upgradeconverter once it
// has copied eve-user-apps' content and image records into k8s.io
// (pkg/pillar/cmd/upgradeconverter/containerd_namespace.go).
const namespacePortSentinel = containerdRoot + "/.eve-namespace-port-done"

// sweptNamespaces are the namespaces whose overlayfs snapshots the
// migration removes.
var sweptNamespaces = []string{kubectlx.K8sContainerdNamespace, eveUserAppsNamespace}

// OnProgress is called, when set, each time the migration finishes an
// image. Set by main to the join watchdog's progress hook, since a long
// migration would otherwise look like a stalled join; a package variable
// because images does not import monitor.
var OnProgress func(stage string)

// eveDownloadedLabel marks the image records pillar creates: pillar's
// types.EVEDownloadedLabel and EVEDownloadedValue.
const (
	eveDownloadedLabel = "eve-downloaded"
	eveDownloadedValue = "true"
)

// MigrateResult reports what MigrateFromOverlayfs did.
type MigrateResult struct {
	// SystemImagesDropped counts the image records deleted: those the
	// payload supersedes, whose names ImportAll registers again, and those
	// EVE-kvm left in eve-user-apps.
	SystemImagesDropped int
	// SnapshotsRemoved and BytesFreed count the overlayfs snapshots the
	// sweep removed in both namespaces. Those the GC reaped with the
	// dropped records are not in them.
	SnapshotsRemoved int
	BytesFreed       int64
	// Converted and ConvertFailed count the images unpacked into EROFS.
	Converted     int
	ConvertFailed int
	Elapsed       time.Duration
}

// imageFacts is what the classification knows about one image record.
type imageFacts struct {
	Name   string
	Target digest.Digest
	// Config is the image's config blob: containerd records an unpack in
	// a label on it (core/unpack/unpacker.go), not on the image record.
	Config      digest.Digest
	OnOverlayfs bool
	// EVEDownloaded is pillar's label on the record, Pinned CRI's pin.
	EVEDownloaded bool
	Pinned        bool
}

// unpinned reports whether f is an image pillar created before it pinned
// its records: kubelet's image GC could delete it, and pillar starts its
// pods with imagePullPolicy Never.
func (f imageFacts) unpinned() bool {
	return f.EVEDownloaded && !f.Pinned
}

// MigrateFromOverlayfs moves the images an overlayfs release left behind
// into EROFS. It must run before k3s starts, while nothing uses an
// overlayfs snapshot and kubelet cannot see an image mid-move. And it
// must run only on a committed partition: until then EVE can fall back to
// the release the update replaced, which must find what it left as it
// left it. Prepare skips it otherwise, and kube-init holds k3s for the
// commit while OverlayfsSnapshotsLeft reports a snapshot.
//
// It does nothing unless an overlayfs snapshot is left, in k8s.io or in
// eve-user-apps, an image's config still records one, EVE-kvm left a
// record in eve-user-apps, or an app image pillar created is not pinned.
// Otherwise it drops the records of the system images that registration
// replaces, pins pillar's app images, drops everything EVE-kvm left in
// eve-user-apps once pillar has copied it into k8s.io, removes every
// overlayfs snapshot, and runs a synchronous GC pass so their space is
// free; if a snapshot was held, it sweeps and collects once more. Only
// when a walk after that finds no overlayfs snapshot left does it unpack
// each remaining image into EROFS, one at a time: the EROFS copies take at
// most the space the overlayfs ones did. Each layer is synced to disk
// before its snapshot is committed, and an image's overlayfs label goes
// only once the whole image is synced, so a migration cut off by a power
// loss, or an image that failed to convert, is picked up by the next boot.
//
// Only setup failures are returned, containerd going away mid-way among
// them. An image that fails to convert otherwise keeps its record, and
// containerd unpacks it when a container needs it.
func MigrateFromOverlayfs(ctx context.Context, socket, layoutDir, listPath string) (MigrateResult, error) {
	start := time.Now()
	client, err := containerd.New(socket)
	if err != nil {
		return MigrateResult{}, fmt.Errorf("containerd client: %w", err)
	}
	defer func() { _ = client.Close() }()
	ctx = namespaces.WithNamespace(ctx, kubectlx.K8sContainerdNamespace)

	if err := probeContainerd(ctx, client); err != nil {
		return MigrateResult{}, err
	}

	facts, unreadable, err := listImageFacts(ctx, client)
	if err != nil {
		return MigrateResult{}, err
	}
	m := migration{
		images:     client.ImageService(),
		containers: client.ContainerService(),
		content:    client.ContentStore(),
		overlayfs:  client.SnapshotService(overlayfsSnapshotter),
		unpack: func(ctx context.Context, name string) error {
			return unpackImage(ctx, client, name)
		},
		syncfs: func() error {
			return syncFilesystem(containerdRoot)
		},
		gc: func(ctx context.Context) error {
			return collectGarbage(ctx, client.LeasesService())
		},
		namespacePorted: func() bool {
			_, err := os.Stat(namespacePortSentinel)
			return err == nil
		},
		freeSpace: func() (uint64, error) {
			return freeBytes(containerdRoot)
		},
		progress: func(stage string) {
			if OnProgress != nil {
				OnProgress(stage)
			}
		},
		unreadable: unreadable,
	}
	needed, err := m.needed(ctx, facts)
	if err != nil {
		return MigrateResult{}, err
	}
	if !needed {
		return MigrateResult{}, nil
	}

	payloadTargets, payloadNames, err := payloadIdentity(layoutDir, listPath)
	if err != nil {
		return MigrateResult{}, err
	}

	ctx, done, err := client.WithLease(ctx)
	if err != nil {
		return MigrateResult{}, fmt.Errorf("create lease: %w", err)
	}
	defer func() { _ = done(ctx) }()

	res, err := m.run(ctx, facts, payloadTargets, payloadNames)
	res.Elapsed = time.Since(start).Round(time.Millisecond)
	log.Printf("migrate: dropped=%d removed=%d freed=%d converted=%d failed=%d elapsed=%s",
		res.SystemImagesDropped, res.SnapshotsRemoved, res.BytesFreed,
		res.Converted, res.ConvertFailed, res.Elapsed)
	return res, err
}

// OverlayfsSnapshotsLeft reports whether an overlayfs snapshot is left in
// k8s.io or eve-user-apps, and changes nothing. Only a release that
// unpacked its images into overlayfs leaves one, and while it is left,
// what a fallback to that release would find must stay as it is.
//
// The whole call is bounded by servingTimeout, not only its health check:
// a containerd that answers that but stalls on the walk would otherwise
// hold the caller for as long as its ctx allows. An error means the
// answer is unknown, not that none is left.
func OverlayfsSnapshotsLeft(ctx context.Context, socket string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, servingTimeout)
	defer cancel()
	client, err := containerd.New(socket)
	if err != nil {
		return false, fmt.Errorf("containerd client: %w", err)
	}
	defer func() { _ = client.Close() }()
	ctx = namespaces.WithNamespace(ctx, kubectlx.K8sContainerdNamespace)
	if err := probeContainerd(ctx, client); err != nil {
		return false, err
	}
	return overlayfsLeft(ctx, client.SnapshotService(overlayfsSnapshotter))
}

// migration is what MigrateFromOverlayfs acts on, apart from the client so
// the tests can fake it.
type migration struct {
	images     ctrdimages.Store
	containers containers.Store
	content    content.Store
	overlayfs  snapshots.Snapshotter
	unpack     func(ctx context.Context, name string) error
	syncfs     func() error
	gc         func(ctx context.Context) error
	// namespacePorted reports whether pillar has copied eve-user-apps'
	// records into k8s.io.
	namespacePorted func() bool
	// freeSpace returns the bytes free on /persist.
	freeSpace func() (uint64, error)
	// progress is told of each image the conversion finishes.
	progress func(stage string)
	// unreadable describes the image records listImageFacts skipped.
	unreadable []string
}

// needed reports whether there is anything to migrate: an overlayfs
// snapshot in a swept namespace, an image whose config still records one,
// an unpinned app image, or a record EVE-kvm left in eve-user-apps.
func (m migration) needed(ctx context.Context, facts []imageFacts) (bool, error) {
	for _, f := range facts {
		if f.OnOverlayfs || f.unpinned() {
			return true, nil
		}
	}
	if left, err := overlayfsLeft(ctx, m.overlayfs); err != nil || left {
		return left, err
	}
	return m.eveUserAppsLeft(ctx)
}

// overlayfsLeft reports whether sn, the overlayfs snapshotter, holds a
// snapshot in a swept namespace.
func overlayfsLeft(ctx context.Context, sn snapshots.Snapshotter) (bool, error) {
	for _, ns := range sweptNamespaces {
		found, err := hasSnapshots(namespaces.WithNamespace(ctx, ns), sn)
		if err != nil {
			return false, fmt.Errorf("walk %s snapshots in %s: %w", overlayfsSnapshotter, ns, err)
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

// eveUserAppsLeft reports whether eve-user-apps holds an image or a
// container record. Pillar records an image for every content tree, VM
// disks included, so a node that ran only VMs has records and no snapshot.
func (m migration) eveUserAppsLeft(ctx context.Context) (bool, error) {
	ctx = namespaces.WithNamespace(ctx, eveUserAppsNamespace)
	imgs, err := m.images.List(ctx)
	if err != nil {
		return false, fmt.Errorf("list %s images: %w", eveUserAppsNamespace, err)
	}
	if len(imgs) > 0 {
		return true, nil
	}
	ctrs, err := m.containers.List(ctx)
	if err != nil {
		return false, fmt.Errorf("list %s containers: %w", eveUserAppsNamespace, err)
	}
	return len(ctrs) > 0, nil
}

func (m migration) run(ctx context.Context, facts []imageFacts,
	payloadTargets map[digest.Digest]struct{}, payloadNames map[string]struct{}) (MigrateResult, error) {
	var res MigrateResult
	for _, u := range m.unreadable {
		log.Printf("WARNING: migration: %s; leaving it as is", u)
	}
	byName := make(map[string]imageFacts, len(facts))
	for _, f := range facts {
		byName[f.Name] = f
	}
	drop, convert := classifyImages(facts, payloadTargets, payloadNames)
	dropping := make(map[string]struct{}, len(drop))
	for _, name := range drop {
		dropping[name] = struct{}{}
	}

	// A tag goes only with all its image's digest names, which come first:
	// left alone, a digest name is no longer superseded on the next boot,
	// and would be converted.
	aliasLeft := make(map[digest.Digest]struct{})
	for _, name := range drop {
		target := byName[name].Target
		if _, left := aliasLeft[target]; left && !isDigestName(name) {
			log.Printf("WARNING: migration: kept %s with a digest name of its image; "+
				"the next boot tries again", name)
			continue
		}
		if err := m.images.Delete(ctx, name); err != nil && !errdefs.IsNotFound(err) {
			log.Printf("WARNING: migration: drop %s: %v; the next boot tries again", name, err)
			if isDigestName(name) {
				aliasLeft[target] = struct{}{}
			}
			continue
		}
		res.SystemImagesDropped++
		log.Printf("migration: dropped %s, superseded by the payload", name)
	}
	m.pinAppImages(ctx, facts, dropping)
	n, err := m.removeEveUserApps(ctx)
	res.SystemImagesDropped += n
	if err != nil {
		return res, fmt.Errorf("%s: %w", eveUserAppsNamespace, err)
	}

	freed, err := m.freeOverlayfs(ctx, &res)
	if err != nil {
		return res, err
	}
	if !freed {
		log.Printf("WARNING: migration: the overlayfs space is not all free; " +
			"no image is converted this boot, the next boot tries again")
		return res, nil
	}

	cleared := make(map[digest.Digest]struct{})
	clearLabel := func(f imageFacts) {
		if _, ok := cleared[f.Config]; ok {
			return
		}
		if err := clearSnapshotGCLabel(ctx, m.content, f.Config, overlayfsSnapshotter); err != nil {
			log.Printf("WARNING: migration: %s: %v", f.Name, err)
			return
		}
		cleared[f.Config] = struct{}{}
	}

	// A record whose drop failed keeps its label for the next boot, and an
	// image to convert loses it only once it is in EROFS. The label is on
	// the config, which records of other targets can share.
	converting := make(map[digest.Digest]struct{}, len(convert))
	for _, name := range convert {
		converting[byName[name].Config] = struct{}{}
	}
	for _, f := range facts {
		_, dropped := dropping[f.Name]
		_, toConvert := converting[f.Config]
		if f.OnOverlayfs && !dropped && !toConvert {
			clearLabel(f)
		}
	}

	if len(convert) > 0 {
		if free, err := m.freeSpace(); err != nil {
			log.Printf("WARNING: migration: free space of %s: %v", containerdRoot, err)
		} else {
			log.Printf("migration: %d bytes free on %s before converting %d image(s)",
				free, containerdRoot, len(convert))
		}
	}
	for i, name := range convert {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		t0 := time.Now()
		err := m.unpack(ctx, name)
		if err == nil {
			err = m.syncfs()
		}
		if err != nil {
			res.ConvertFailed++
			// containerd is gone: every later image would fail the same way,
			// and only IMPORTING can start it again.
			if errdefs.IsUnavailable(err) {
				return res, fmt.Errorf("convert %s: containerd not reachable: %w", name, err)
			}
			log.Printf("WARNING: migration: convert %s: %v; the next boot tries again", name, err)
		} else {
			res.Converted++
			clearLabel(byName[name])
			log.Printf("migration: converted %s to %s in %s (%d/%d)", name, erofsSnapshotter,
				time.Since(t0).Round(time.Millisecond), i+1, len(convert))
		}
		m.progress(fmt.Sprintf("image conversion %d/%d", i+1, len(convert)))
	}
	return res, nil
}

// classifyImages decides what the migration does with each image record:
//
//   - a record of a payload manifest is kept: ImportAll places it;
//   - a payload name, or any tag of the external-boot-image, unpacked into
//     overlayfs is dropped, since ImportAll registers that name again. So
//     are the digest names CRI added for the same target: they name the
//     superseded image, and CRI adds its own to the one that replaces it;
//   - any other image unpacked into overlayfs is converted, once per
//     target. That includes older versions of system images: a cluster
//     that has not upgraded its components still runs them;
//   - an image not in overlayfs (in EROFS already, or never unpacked) is
//     left alone.
//
// Digest names come first in drop: if the drop is cut short after a name
// went, the next boot would no longer see its digest names as superseded
// and would convert them.
func classifyImages(imgs []imageFacts, payloadTargets map[digest.Digest]struct{},
	payloadNames map[string]struct{}) (drop, convert []string) {
	inPayload := func(img imageFacts) bool {
		_, ok := payloadTargets[img.Target]
		return ok
	}
	reregistered := func(name string) bool {
		_, ok := payloadNames[name]
		return ok || strings.HasPrefix(name, ExternalBootImageName+":")
	}
	supersededTargets := make(map[digest.Digest]struct{})
	for _, img := range imgs {
		if reregistered(img.Name) && img.OnOverlayfs && !inPayload(img) {
			supersededTargets[img.Target] = struct{}{}
		}
	}
	var anchors []string
	converting := make(map[digest.Digest]struct{})
	for _, img := range imgs {
		if inPayload(img) {
			continue
		}
		_, superseded := supersededTargets[img.Target]
		switch {
		case reregistered(img.Name) && img.OnOverlayfs:
			anchors = append(anchors, img.Name)
		case superseded && isDigestName(img.Name):
			drop = append(drop, img.Name)
		case img.OnOverlayfs:
			if _, ok := converting[img.Target]; ok {
				continue
			}
			converting[img.Target] = struct{}{}
			convert = append(convert, img.Name)
		}
	}
	return append(drop, anchors...), convert
}

// isDigestName reports whether name is one CRI adds by digest:
// repo@sha256:<hex>, or sha256:<hex> for the image ID.
func isDigestName(name string) bool {
	return strings.HasPrefix(name, "sha256:") || strings.Contains(name, "@sha256:")
}

// maxSnapshotsLogged caps how many of the snapshots left are named.
const maxSnapshotsLogged = 20

// freeOverlayfs removes every overlayfs snapshot in the swept namespaces
// and runs a synchronous GC pass, and reports whether none is left. A
// snapshot can be held only for a moment: by a child created while the
// sweep ran, which the GC then removes. So when the first sweep leaves
// some, it sweeps again after the GC, and runs the GC again. Whether the
// space is free is decided after that, from a fresh walk; each snapshot
// left is logged with what its own last Remove said. A GC failure leaves
// the space not free, and what is left is logged all the same. Only a
// failed walk is returned.
func (m migration) freeOverlayfs(ctx context.Context, res *MigrateResult) (bool, error) {
	sweep := func() (map[string]map[string]error, error) {
		left := make(map[string]map[string]error)
		for _, ns := range sweptNamespaces {
			removed, bytes, failed, err := removeAllSnapshots(namespaces.WithNamespace(ctx, ns), m.overlayfs)
			res.SnapshotsRemoved += removed
			res.BytesFreed += bytes
			if err != nil {
				return nil, fmt.Errorf("remove %s snapshots in %s: %w", overlayfsSnapshotter, ns, err)
			}
			if len(failed) > 0 {
				left[ns] = failed
			}
		}
		return left, nil
	}
	gc := func() bool {
		if err := m.gc(ctx); err != nil {
			log.Printf("WARNING: migration: garbage collection: %v", err)
			return false
		}
		return true
	}

	// logLeft walks what is left, logs it and returns how many there are.
	logLeft := func(left map[string]map[string]error) (int, error) {
		remaining := 0
		for _, ns := range sweptNamespaces {
			infos, err := snapshotInfos(namespaces.WithNamespace(ctx, ns), m.overlayfs)
			if err != nil {
				return 0, fmt.Errorf("walk %s snapshots in %s: %w", overlayfsSnapshotter, ns, err)
			}
			for _, info := range infos {
				if remaining++; remaining > maxSnapshotsLogged {
					continue
				}
				parent := info.Parent
				if parent == "" {
					parent = "none"
				}
				why := left[ns][info.Name]
				if why == nil {
					why = errors.New("not swept, created after the sweep")
				}
				log.Printf("WARNING: migration: %s: snapshot %s (%s, parent %s) left: %v",
					ns, info.Name, strings.ToLower(info.Kind.String()), parent, why)
			}
		}
		if remaining > maxSnapshotsLogged {
			log.Printf("WARNING: migration: and %d more overlayfs snapshot(s) left",
				remaining-maxSnapshotsLogged)
		}
		return remaining, nil
	}

	left, err := sweep()
	if err != nil {
		return false, err
	}
	if !gc() {
		_, err := logLeft(left)
		return false, err
	}
	if len(left) > 0 {
		for ns, failed := range left {
			log.Printf("migration: %s: %d snapshot(s) held; sweeping again after garbage collection",
				ns, len(failed))
		}
		if left, err = sweep(); err != nil {
			return false, err
		}
		if !gc() {
			_, err := logLeft(left)
			return false, err
		}
	}
	remaining, err := logLeft(left)
	return err == nil && remaining == 0, err
}

// removeAllSnapshots removes every snapshot in sn and returns how many it
// removed, the space they used, and, for each snapshot it could not
// remove, the error its last Remove returned. A parent cannot go while a
// child uses it, so it sweeps until a round removes nothing: each round
// removes at least the current leaves. NotFound counts as removed, with no
// space, since the GC got there first. Only a failed walk, or ctx ending,
// is returned as err.
func removeAllSnapshots(ctx context.Context, sn snapshots.Snapshotter) (removed int, bytes int64,
	failed map[string]error, err error) {
	infos, err := snapshotInfos(ctx, sn)
	if err != nil {
		return 0, 0, nil, err
	}
	sizes := make(map[string]int64, len(infos))
	pending := make([]string, 0, len(infos))
	for _, info := range infos {
		pending = append(pending, info.Name)
		if u, uerr := sn.Usage(ctx, info.Name); uerr == nil {
			sizes[info.Name] = u.Size
		}
	}

	for len(pending) > 0 {
		var stuck []string
		failed = make(map[string]error)
		for _, name := range pending {
			if err := ctx.Err(); err != nil {
				return removed, bytes, nil, err
			}
			switch rerr := sn.Remove(ctx, name); {
			case rerr == nil:
				removed++
				bytes += sizes[name]
			case errdefs.IsNotFound(rerr):
				removed++
			default:
				stuck = append(stuck, name)
				failed[name] = rerr
			}
		}
		if len(stuck) == len(pending) {
			return removed, bytes, failed, nil
		}
		pending = stuck
	}
	return removed, bytes, nil, nil
}

// pinAppImages pins the images pillar downloaded (app images and the staged
// baseOS rootfs, both carry its label) before it pinned its records, except
// those being dropped. Only the pin label is written, so
// nothing else on the record changes. A failure is logged; the record
// keeps the gate open, so the next boot tries again.
func (m migration) pinAppImages(ctx context.Context, facts []imageFacts, dropping map[string]struct{}) {
	pinned := 0
	for _, f := range facts {
		if _, dropped := dropping[f.Name]; dropped || !f.unpinned() {
			continue
		}
		img := ctrdimages.Image{Name: f.Name, Labels: map[string]string{criPinnedLabel: criPinnedLabelValue}}
		if _, err := m.images.Update(ctx, img, "labels."+criPinnedLabel); err != nil {
			log.Printf("WARNING: migration: pin %s: %v; the next boot tries again", f.Name, err)
			continue
		}
		pinned++
	}
	if pinned > 0 {
		log.Printf("migration: pinned %d images pillar downloaded", pinned)
	}
}

// removeEveUserApps deletes every container and image record in
// eve-user-apps, and returns how many images it deleted. Their snapshots go
// with the sweep. It does nothing until pillar has copied the namespace's
// records into k8s.io: until then they alone keep the EVE-kvm blobs, and
// they keep the gate open for the next boot.
func (m migration) removeEveUserApps(ctx context.Context) (int, error) {
	if !m.namespacePorted() {
		log.Printf("migration: %s is kept until pillar has copied its records into %s (%s)",
			eveUserAppsNamespace, kubectlx.K8sContainerdNamespace, namespacePortSentinel)
		return 0, nil
	}
	ctx = namespaces.WithNamespace(ctx, eveUserAppsNamespace)
	ctrs, err := m.containers.List(ctx)
	if err != nil {
		return 0, fmt.Errorf("list containers: %w", err)
	}
	ctrsDeleted := 0
	for _, c := range ctrs {
		if err := m.containers.Delete(ctx, c.ID); err != nil && !errdefs.IsNotFound(err) {
			log.Printf("WARNING: migration: delete %s container %s: %v", eveUserAppsNamespace, c.ID, err)
			continue
		}
		ctrsDeleted++
	}
	imgs, err := m.images.List(ctx)
	if err != nil {
		return 0, fmt.Errorf("list images: %w", err)
	}
	deleted := 0
	for _, img := range imgs {
		if err := m.images.Delete(ctx, img.Name); err != nil && !errdefs.IsNotFound(err) {
			log.Printf("WARNING: migration: delete %s image %s: %v", eveUserAppsNamespace, img.Name, err)
			continue
		}
		deleted++
	}
	if len(ctrs)+len(imgs) > 0 {
		log.Printf("migration: deleted %d container(s) and %d image(s) EVE-kvm left in %s",
			ctrsDeleted, deleted, eveUserAppsNamespace)
	}
	return deleted, nil
}

// hasSnapshots reports whether sn holds any snapshot.
func hasSnapshots(ctx context.Context, sn snapshots.Snapshotter) (bool, error) {
	infos, err := snapshotInfos(ctx, sn)
	return len(infos) > 0, err
}

// snapshotInfos returns every snapshot in sn.
func snapshotInfos(ctx context.Context, sn snapshots.Snapshotter) ([]snapshots.Info, error) {
	var infos []snapshots.Info
	err := sn.Walk(ctx, func(_ context.Context, info snapshots.Info) error {
		infos = append(infos, info)
		return nil
	})
	return infos, err
}

// collectGarbage runs one GC pass and returns once it has freed the space:
// deleting a lease synchronously waits for the collection it schedules,
// snapshot directories and content blobs included.
func collectGarbage(ctx context.Context, ls leases.Manager) error {
	l, err := ls.Create(ctx, leases.WithRandomID(), leases.WithExpiration(time.Hour))
	if err != nil {
		return fmt.Errorf("create lease: %w", err)
	}
	return ls.Delete(ctx, l, leases.SynchronousDelete)
}

// clearSnapshotGCLabel removes config's reference to its snapshots in
// snapshotter. An update naming a label the info does not carry removes
// it.
func clearSnapshotGCLabel(ctx context.Context, cs content.Store, config digest.Digest, snapshotter string) error {
	label := gcSnapshotLabelPrefix + snapshotter
	_, err := cs.Update(ctx, content.Info{Digest: config}, "labels."+label)
	if err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("clear %s on %s: %w", label, config, err)
	}
	return nil
}

// payloadIdentity returns the manifests and the names the running payload
// ships.
func payloadIdentity(layoutDir, listPath string) (map[digest.Digest]struct{}, map[string]struct{}, error) {
	imgs, err := parseLayout(layoutDir)
	if err != nil {
		return nil, nil, fmt.Errorf("parse layout: %w", err)
	}
	refMap, err := loadRefMap(listPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load ref map: %w", err)
	}
	targets := make(map[digest.Digest]struct{}, len(imgs))
	for _, img := range imgs {
		targets[img.Manifest.Digest] = struct{}{}
	}
	names := make(map[string]struct{}, len(refMap))
	for _, name := range refMap {
		names[name] = struct{}{}
	}
	return targets, names, nil
}

// listImageFacts reads every image record: whether containerd unpacked it
// into overlayfs, and pillar's and CRI's labels on it.
// An image whose manifest or config cannot be read is left alone, and
// described in unreadable: the caller logs it only on a boot that
// migrates.
func listImageFacts(ctx context.Context, client *containerd.Client) (facts []imageFacts, unreadable []string, err error) {
	imgs, err := client.ListImages(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list images: %w", err)
	}
	cs := client.ContentStore()
	label := gcSnapshotLabelPrefix + overlayfsSnapshotter
	facts = make([]imageFacts, 0, len(imgs))
	for _, img := range imgs {
		manifest, err := ctrdimages.Manifest(ctx, cs, img.Target(), img.Platform())
		if err != nil {
			unreadable = append(unreadable, fmt.Sprintf("%s: read manifest: %v", img.Name(), err))
			continue
		}
		cfg := manifest.Config
		info, err := cs.Info(ctx, cfg.Digest)
		if err != nil {
			unreadable = append(unreadable, fmt.Sprintf("%s: config %s: %v", img.Name(), cfg.Digest, err))
			continue
		}
		_, onOverlayfs := info.Labels[label]
		labels := img.Labels()
		facts = append(facts, imageFacts{
			Name:          img.Name(),
			Target:        img.Target().Digest,
			Config:        cfg.Digest,
			OnOverlayfs:   onOverlayfs,
			EVEDownloaded: labels[eveDownloadedLabel] == eveDownloadedValue,
			Pinned:        labels[criPinnedLabel] == criPinnedLabelValue,
		})
	}
	return facts, unreadable, nil
}

// freeBytes returns the bytes free to an unprivileged writer on the
// filesystem that holds dir.
func freeBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	return st.Bavail * uint64(st.Bsize), nil
}
