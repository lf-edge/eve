// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

// gcRefLabels builds the containerd.io/gc.ref.content.* labels naming a
// manifest's children (config + layers) so the GC keeps the whole image
// graph reachable from the image record.
func gcRefLabels(children []ocispec.Descriptor) map[string]string {
	labels := make(map[string]string, len(children))
	for i, c := range children {
		labels[fmt.Sprintf("containerd.io/gc.ref.content.%d", i)] = c.Digest.String()
	}
	return labels
}

// erofsSnapshotter is the snapshotter whose snapshots kube-init places
// the payload's pre-built layers into. Must match snapshotter in
// pkg/kube/config-k3s.toml.
const erofsSnapshotter = "erofs"

// payloadLabel marks every image record this package registers, so records
// of a previous payload (an upgrade, then a rollback) can be told apart
// from images kubelet pulled itself.
const (
	payloadLabel      = "eve.lfedge.org/kube-images"
	payloadLabelValue = "payload"
)

// criPinnedLabel makes CRI report an image as pinned (containerd
// internal/cri/labels/labels.go), and kubelet's image GC never removes a
// pinned image. A payload image it removed would come back only at the
// next IMPORTING, and until then kubelet would pull it from its registry,
// which the payload is there to avoid.
const (
	criPinnedLabel      = "io.cri-containerd.pinned"
	criPinnedLabelValue = "pinned"
)

// withPin makes an import pin the records it creates or updates, as
// putImage pins the payload's.
func withPin() containerd.ImportOpt {
	return containerd.WithImageLabels(map[string]string{criPinnedLabel: criPinnedLabelValue})
}

// registerLayout registers every image in the OCI layout into the k8s.io
// containerd namespace: content refs (metadata-only when the blobs were
// staged into the store and the sharing policy is "shared"; a correct
// copy otherwise) plus image records named with the real registry refs.
// It also places each image's layers as erofs snapshots. Best-effort per
// image: one image's failure leaves the rest registered. keepCopies keeps
// a previous release's copied images (see ImportAll).
func registerLayout(ctx context.Context, socket, layoutDir, listPath string, keepCopies bool) error {
	imgs, err := parseLayout(layoutDir)
	if err != nil {
		return fmt.Errorf("parse layout: %w", err)
	}
	refMap, err := loadRefMap(listPath)
	if err != nil {
		return fmt.Errorf("load ref map: %w", err)
	}

	client, err := containerd.New(socket)
	if err != nil {
		return fmt.Errorf("containerd client: %w", err)
	}
	ctx = namespaces.WithNamespace(ctx, kubectlx.K8sContainerdNamespace)

	// Probe reachability once up front: a dead or not-yet-listening socket
	// would otherwise fail every image's first RPC individually, producing
	// a wall of per-image warnings instead of one clear setup error.
	if err := probeContainerd(ctx, client); err != nil {
		_ = client.Close()
		return err
	}
	defer func() { _ = client.Close() }()

	// Hold a lease across the whole import so each blob is GC-protected the
	// moment WriteBlob records it (the shared short-circuit adds leased
	// content), and stays protected until every image record is created and
	// references it. Without this, containerd's GC reaps freshly written but
	// not-yet-referenced content mid-import.
	ctx, done, err := client.WithLease(ctx)
	if err != nil {
		return fmt.Errorf("create lease: %w", err)
	}
	defer func() { _ = done(ctx) }()

	cs := client.ContentStore()
	is := client.ImageService()
	sn := client.SnapshotService(erofsSnapshotter)

	// contentStoreBlobs duplicates `root` from pkg/kube/config-k3s.toml. If
	// that root ever moves, staging would write symlinks into a directory
	// nothing reads and every blob would be copied instead -- correct, but
	// silently several GB slower. Say so rather than letting it pass.
	if _, err := os.Stat(contentStoreBlobs); err != nil {
		log.Printf("WARNING: content store %s not found (%v); images will be "+
			"copied instead of staged -- has containerd's root moved in config-k3s.toml?",
			contentStoreBlobs, err)
	}

	// Before the stale records below are deleted, or containerd's GC
	// cannot remove their snapshots.
	n, err := replaceDanglingPlacedLinks(erofsSnapshotsDir, layoutDir)
	if n > 0 {
		log.Printf("kube-images: %d placed layer(s) lost their payload blob; "+
			"replaced their links with empty files so containerd's GC can remove them", n)
	}
	if err != nil {
		log.Printf("WARNING: replace placed layer links whose payload blob is gone: %v", err)
	}

	importStart := time.Now()
	var registered, staged, unpacked, failed int
	var stageTotal time.Duration
	claimed := make(map[string]bool, len(imgs))
	for _, img := range imgs {
		name := refMap[img.RefName]
		if name == "" {
			log.Printf("WARNING: no name mapping for %q, skipping", img.RefName)
			continue
		}
		claimed[name] = true
		if err := registerOne(ctx, cs, is, layoutDir, img, name); err != nil {
			log.Printf("WARNING: register %s: %v", name, err)
			continue
		}
		registered++
		// Place the layers so pods find their snapshots at CreateContainer;
		// on failure fall back to a copying unpack.
		t0 := time.Now()
		copied := false
		if perr := placeLayers(ctx, sn, cs, layoutDir, img); perr != nil {
			log.Printf("WARNING: place snapshots for %s: %v; falling back to unpack", name, perr)
			uerr := unpackImage(ctx, client, name)
			if uerr != nil {
				// An image record with no snapshot is worse than no
				// record: kubelet sees the image as present, never
				// pulls, and every pod using it dies at
				// CreateContainer. Dropping the record restores the
				// pull fallback this whole path is predicated on.
				log.Printf("ERROR: %s has no snapshot (place: %v; unpack: %v); "+
					"removing the image record so kubelet re-pulls it", name, perr, uerr)
				if derr := is.Delete(ctx, name); derr != nil {
					log.Printf("ERROR: delete %s: %v; pods using it will fail at "+
						"CreateContainer", name, derr)
				}
				registered--
				failed++
				continue
			}
			unpacked++
			copied = true
		}
		d := time.Since(t0)
		stageTotal += d
		staged++
		how := "placed"
		if copied {
			how = "unpacked (copied)"
		}
		log.Printf("kube-images: %s %s for %s in %s (%d/%d)",
			how, name, erofsSnapshotter, d.Round(time.Millisecond), staged, len(imgs))
	}

	// claimed holds every name attempted, not only the successes, so a
	// transient failure never deletes a record the payload still contains.
	keep := make(map[string]struct{}, len(claimed))
	for name := range claimed {
		keep[name] = struct{}{}
	}
	removed, err := removeStalePayloadRecords(ctx, is, keep, func(d digest.Digest) bool {
		return keepCopies && blobKind(contentStoreBlobs, d.Encoded()) == "regular"
	})
	if removed > 0 {
		log.Printf("kube-images: removed %d stale payload image record(s)", removed)
	}
	if err != nil {
		log.Printf("WARNING: remove stale payload image records: %v", err)
	}

	// A catalog entry with no image in the payload is a build-side
	// mistake that is otherwise invisible here: the device simply never
	// mentions it, and it resurfaces as a slow or impossible network pull
	// on a constrained node.
	for _, name := range refMap {
		if !claimed[name] {
			log.Printf("ERROR: %s is in the catalog but not in the payload; "+
				"kubelet will have to pull it", name)
		}
	}

	logf := log.Printf
	if failed > 0 {
		logf("ERROR: %d image(s) ended up with no snapshot; their pods depend on a "+
			"network pull", failed)
	}
	logf("kube-images: registerLayout done: %d registered, %d with snapshots "+
		"(%d needed a copying unpack), %d failed, stage-time %s, wall %s",
		registered, staged, unpacked, failed, stageTotal.Round(time.Second),
		time.Since(importStart).Round(time.Second))
	return nil
}

// blobKind reports how a blob (given by its digest hex) is materialised in
// the content store dir: "symlink" (staged, zero-copy),
// "regular" (copied), or "absent" — used for the per-image zero-copy tally.
func blobKind(dir, hex string) string {
	fi, err := os.Lstat(filepath.Join(dir, hex))
	if err != nil {
		return "absent"
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "symlink"
	}
	return "regular"
}

func registerOne(ctx context.Context, cs content.Store, is ctrdimages.Store,
	layoutDir string, img layoutImage, name string) error {
	var zerocopy, copied int
	for _, b := range img.Blobs {
		src := blobPath(layoutDir, b)
		dst := filepath.Join(contentStoreBlobs, b.Digest.Encoded())
		if b.Digest == img.Manifest.Digest {
			if err := stageManifest(src, dst); err != nil {
				return err
			}
		} else if _, lerr := linkBlob(src, dst); lerr != nil {
			log.Printf("WARNING: stage %s %s: %v; this blob will be copied to "+
				"/persist instead of staged", name, b.Digest, lerr)
		}
		f, err := os.Open(src)
		if err != nil {
			return fmt.Errorf("open blob %s: %w", b.Digest, err)
		}
		// WriteBlob short-circuits to metadata-only when the staged symlink
		// resolves in the backend store (shared policy); otherwise it copies
		// from f. Either way correct.
		writeErr := content.WriteBlob(ctx, cs, "kube-images-"+b.Digest.String(), f, b)
		_ = f.Close()
		if writeErr != nil {
			return fmt.Errorf("write blob %s: %w", b.Digest, writeErr)
		}
		if blobKind(contentStoreBlobs, b.Digest.Encoded()) == "symlink" {
			zerocopy++
		} else {
			copied++
		}
	}
	// The manifest carries containerd.io/gc.ref.content.* labels naming its
	// config + layers. Without them GC can't see the manifest's children and
	// reaps every config/layer once our lease releases, leaving image records
	// whose content is incomplete.
	//
	// Set with an explicit Update rather than as WriteBlob options: WriteBlob
	// only passes its options down to Commit, and returns early without
	// calling it when the digest is already recorded in the metadata store --
	// which is the case for any blob already registered by an earlier image.
	// An Update applies either way and is idempotent.
	labels := gcRefLabels(img.Blobs[1:])
	fieldpaths := make([]string, 0, len(labels))
	for k := range labels {
		fieldpaths = append(fieldpaths, "labels."+k)
	}
	if _, err := cs.Update(ctx, content.Info{
		Digest: img.Manifest.Digest,
		Labels: labels,
	}, fieldpaths...); err != nil {
		return fmt.Errorf("label manifest with content refs: %w", err)
	}

	if err := putImage(ctx, is, name, img.Manifest); err != nil {
		return err
	}
	log.Printf("kube-images: registered %s (%d blobs, %d zero-copy, %d copied)",
		name, len(img.Blobs), zerocopy, copied)
	return nil
}

// stageManifest links a manifest blob into the content store and never
// lets WriteBlob copy it: a copied manifest tells a later release that the
// whole image is on /persist (copyLinks writes it last), so a manifest
// that cannot be linked fails the image instead. A regular file already at
// dst is such a copy.
func stageManifest(src, dst string) error {
	if _, err := linkBlob(src, dst); err != nil {
		return fmt.Errorf("stage manifest: %w", err)
	}
	if _, err := os.Stat(dst); err != nil {
		return fmt.Errorf("stage manifest: %s does not resolve: %w", dst, err)
	}
	return nil
}

// putImage creates the image record for name, or repoints an existing
// record at target. The update path is what makes re-tagging safe: the
// content store lives on /persist and survives upgrades and rollbacks, so
// the name may already exist pointing at another release's image, and a
// plain Create would fail with AlreadyExists (the equivalent of
// `ctr image tag --force`). A name moved to another image takes CRI's ID
// record of the image it named along (see removeImages): nothing else
// would find that record, and it would keep the image.
func putImage(ctx context.Context, is ctrdimages.Store, name string, target ocispec.Descriptor) error {
	// Update without fieldpaths replaces the labels, so every call carries
	// all of them.
	image := ctrdimages.Image{
		Name:   name,
		Target: target,
		Labels: map[string]string{
			payloadLabel:   payloadLabelValue,
			criPinnedLabel: criPinnedLabelValue,
		},
	}
	if _, err := is.Create(ctx, image); err != nil {
		if !errdefs.IsAlreadyExists(err) {
			return fmt.Errorf("create image: %w", err)
		}
		prev, gerr := is.Get(ctx, name)
		if _, uerr := is.Update(ctx, image); uerr != nil {
			return fmt.Errorf("create/update image: create=%w update=%w", err, uerr)
		}
		switch {
		case gerr != nil:
			log.Printf("WARNING: %s: read the record before repointing it: %v; "+
				"the image ID record of the image it named may stay", name, gerr)
		case prev.Target.Digest != target.Digest:
			if _, err := removeImages(ctx, is, nil, prev.Target.Digest.String()); err != nil {
				log.Printf("WARNING: %s: delete the image ID record of the image it named: %v",
					name, err)
			}
		}
	}
	return nil
}

// removeStalePayloadRecords deletes the records labelled as payload images
// whose names are not in keep, and returns how many it deleted and every
// delete that failed. Without it an upgrade, rollback, upgrade sequence
// leaves the other release's tags behind, and kubelet sees images whose
// snapshots may be gone. A record whose manifest is copied (copied is
// true for its digest) stays: it is a previous release's image on
// /persist, whole since the copy writes a manifest last (copyLinks) and
// registration never copies one (stageManifest),
// which the cluster runs until the component pass replaces it, and
// RemoveSupersededImages deletes it after that.
func removeStalePayloadRecords(ctx context.Context, is ctrdimages.Store, keep map[string]struct{},
	copied func(digest.Digest) bool) (int, error) {
	imgs, err := is.List(ctx, fmt.Sprintf("labels.%q==%s", payloadLabel, payloadLabelValue))
	if err != nil {
		return 0, fmt.Errorf("list payload images: %w", err)
	}
	stale := make(map[string]struct{})
	for _, img := range imgs {
		if img.Labels[payloadLabel] != payloadLabelValue {
			continue
		}
		if _, ok := keep[img.Name]; ok || copied(img.Target.Digest) {
			continue
		}
		stale[img.Name] = struct{}{}
	}
	return removeImages(ctx, is, stale)
}

// removeImages deletes the records named in names, and returns how many
// records it deleted and every delete that failed. CRI keeps one more
// record per image, named by the image ID (sha256:<config digest>) and
// added for every image when containerd starts; left behind, it would keep
// the image's content. So the ID record of every image that loses a name,
// here or because the name was moved off it (formerTargets, its digest),
// goes too, first, unless a record not in names still names the image. An
// image whose ID record could not be deleted keeps its names, so the next
// run finds it again.
func removeImages(ctx context.Context, is ctrdimages.Store, names map[string]struct{},
	formerTargets ...string) (int, error) {
	if len(names) == 0 && len(formerTargets) == 0 {
		return 0, nil
	}
	imgs, err := is.List(ctx)
	if err != nil {
		return 0, fmt.Errorf("list images: %w", err)
	}
	// By target digest: the images losing a name, and those keeping one.
	losing := make(map[string]struct{})
	for _, t := range formerTargets {
		losing[t] = struct{}{}
	}
	keeping := make(map[string]struct{})
	for _, img := range imgs {
		if _, ok := names[img.Name]; ok {
			losing[img.Target.Digest.String()] = struct{}{}
		} else if !isImageID(img.Name) {
			keeping[img.Target.Digest.String()] = struct{}{}
		}
	}

	removed := 0
	var errs []error
	remove := func(name string) bool {
		if err := is.Delete(ctx, name); err != nil && !errdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("delete %s: %w", name, err))
			return false
		}
		removed++
		return true
	}
	idLeft := make(map[string]struct{})
	for _, img := range imgs {
		target := img.Target.Digest.String()
		_, lose := losing[target]
		_, keep := keeping[target]
		if isImageID(img.Name) && lose && !keep && !remove(img.Name) {
			idLeft[target] = struct{}{}
		}
	}
	for _, img := range imgs {
		_, named := names[img.Name]
		_, left := idLeft[img.Target.Digest.String()]
		if named && !isImageID(img.Name) && !left {
			remove(img.Name)
		}
	}
	return removed, errors.Join(errs...)
}

// isImageID reports whether name is the image ID CRI names an image by.
func isImageID(name string) bool {
	return strings.HasPrefix(name, "sha256:")
}
