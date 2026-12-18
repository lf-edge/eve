// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	// erofsLayerFile is the per-snapshot blob the erofs snapshotter
	// mounts as that layer's lower dir.
	erofsLayerFile = "layer.erofs"

	// erofsLayerMarker is written into every snapshot directory the
	// erofs snapshotter prepares. Its presence is how the differ
	// confirms a directory belongs to that snapshotter, and we use it
	// the same way before writing into one.
	erofsLayerMarker = ".erofslayer"

	// snapshotRefLabel names the chainID a prepared snapshot will be
	// committed as. When that chainID is already committed, containerd's
	// metadata store makes Prepare return AlreadyExists (and leases the
	// snapshot), which placeOne reads as placed.
	snapshotRefLabel = "containerd.io/snapshot.ref"

	// gcSnapshotLabelPrefix plus a snapshotter name labels a content blob
	// with the snapshot it keeps reachable. containerd's own unpack sets
	// one per snapshotter on the image's config blob.
	gcSnapshotLabelPrefix = "containerd.io/gc.ref.snapshot."

	// gcSnapshotRefLabel, set on an image's MANIFEST blob, is how
	// containerd's GC reaches the snapshots belonging to that image
	// (its metadata GC follows this prefix). Without it the
	// snapshots placed here are unreferenced and get reaped.
	gcSnapshotRefLabel = gcSnapshotLabelPrefix + erofsSnapshotter
)

// placeLayers makes an image's layers available as erofs snapshots
// without writing their bytes anywhere.
//
// Unpacking would copy each blob into the snapshot directory; the
// payload is a read-only mount that outlives the boot, so the snapshot
// can point at it instead. Commit only converts an upperdir when
// layer.erofs is MISSING, so one we placed is mounted as-is. chainIDs
// come from the config's diff_ids exactly as the unpacker derives them,
// so the snapshots land under the names CRI looks up at
// CreateContainer.
func placeLayers(ctx context.Context, sn snapshots.Snapshotter, cs content.Store,
	layoutDir string, img layoutImage) error {
	man, err := readManifest(layoutDir, img.Manifest)
	if err != nil {
		return err
	}
	cfg, err := readImageConfig(layoutDir, man.Config)
	if err != nil {
		return err
	}
	if len(cfg.RootFS.DiffIDs) != len(man.Layers) {
		return fmt.Errorf("%d layers but %d diff_ids", len(man.Layers), len(cfg.RootFS.DiffIDs))
	}
	if len(man.Layers) == 0 {
		return fmt.Errorf("no layers")
	}

	chain := identity.ChainIDs(append([]digest.Digest{}, cfg.RootFS.DiffIDs...))
	var parent string
	for i, layer := range man.Layers {
		chainID := chain[i].String()
		if _, serr := sn.Stat(ctx, chainID); serr == nil {
			// Already placed by an earlier image (shared base layer) or
			// by a previous run: nothing to do, but it is still the
			// parent of the next layer.
			parent = chainID
			continue
		}
		if !isErofsLayer(layer.MediaType) {
			return fmt.Errorf("layer %d is %q, not a native erofs layer", i, layer.MediaType)
		}
		if err := placeOne(ctx, sn, chainID, parent, blobPath(layoutDir, layer)); err != nil {
			return fmt.Errorf("layer %d (%s): %w", i, layer.Digest, err)
		}
		parent = chainID
	}

	// Point the GC at the top of the chain before the caller's lease
	// expires, or every snapshot placed above is unreferenced.
	info := content.Info{
		Digest: img.Manifest.Digest,
		Labels: map[string]string{gcSnapshotRefLabel: parent},
	}
	if _, err := cs.Update(ctx, info, "labels."+gcSnapshotRefLabel); err != nil {
		return fmt.Errorf("label manifest with snapshot ref: %w", err)
	}
	return nil
}

// placeOne prepares one snapshot, points its layer file at blob and
// commits it under chainID. AlreadyExists from either Prepare or Commit
// means someone placed this chainID first and is reported as success.
func placeOne(ctx context.Context, sn snapshots.Snapshotter, chainID, parent, blob string) error {
	unique, err := uniquePart()
	if err != nil {
		return err
	}
	key := fmt.Sprintf(snapshots.UnpackKeyFormat, unique, chainID)
	mounts, err := sn.Prepare(ctx, key, parent,
		snapshots.WithLabels(map[string]string{snapshotRefLabel: chainID}))
	if err != nil {
		if errdefs.IsAlreadyExists(err) {
			return nil
		}
		return fmt.Errorf("prepare: %w", err)
	}
	abort := func() {
		if rerr := sn.Remove(ctx, key); rerr != nil && !errdefs.IsNotFound(rerr) {
			log.Printf("WARNING: cleanup snapshot %s: %v", key, rerr)
		}
	}
	dir, err := mountsToLayer(mounts)
	if err != nil {
		abort()
		return err
	}
	link := filepath.Join(dir, erofsLayerFile)
	if err := os.Symlink(blob, link); err != nil {
		abort()
		return fmt.Errorf("link layer blob: %w", err)
	}
	// Stat through the link before committing. Commit treats a missing
	// layer.erofs as "convert the upperdir", so a dangling link would
	// yield a valid-looking snapshot with an empty rootfs -- which fails
	// much later, as a container whose files are simply absent.
	if _, err := os.Stat(link); err != nil {
		abort()
		return fmt.Errorf("layer blob %s does not resolve: %w", blob, err)
	}
	if err := sn.Commit(ctx, chainID, key); err != nil {
		if errdefs.IsAlreadyExists(err) {
			// Someone committed this chainID first. Ours is now an
			// orphan: Commit consumes the key only on success, so
			// without this it accumulates one prepared snapshot per
			// call that loses the race.
			abort()
			return nil
		}
		abort()
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// mountsToLayer returns the snapshot directory that holds layer.erofs, by
// the rule of containerd's internal erofsutils.MountsToLayer (which we
// cannot import) for the active snapshots placeOne prepares.
//
// containerd v2.1 describes such a snapshot with one mount: a bind of its
// fs directory, or an overlay whose upperdir is that directory. v2.2 puts
// an erofs mount for every parent first and the snapshot's own overlay,
// typed "format/mkdir/overlay", last, so the snapshot is the LAST mount and
// only the last element of its type counts. mounts[0] there is a parent,
// whose layer.erofs already exists: linking into it fails and every
// multi-layer image would fall back to a copying unpack. Only v2.2's block
// mode, which EVE does not use, puts the snapshot first, as a "mkfs/" mount.
//
// The .erofslayer marker confirms the directory really belongs to the
// erofs snapshotter before we write into it.
func mountsToLayer(mounts []mount.Mount) (string, error) {
	if len(mounts) == 0 {
		return "", fmt.Errorf("no mounts returned")
	}
	var dir string
	if strings.HasPrefix(mounts[0].Type, "mkfs/") {
		dir = filepath.Dir(mounts[0].Source)
	} else {
		m := mounts[len(mounts)-1]
		switch path.Base(m.Type) {
		case "bind", "erofs":
			dir = filepath.Dir(m.Source)
		case "overlay":
			for _, o := range m.Options {
				if v, ok := strings.CutPrefix(o, "upperdir="); ok {
					dir = filepath.Dir(v)
				}
			}
		default:
			return "", fmt.Errorf("unexpected mount type %q", m.Type)
		}
	}
	if dir == "" {
		return "", fmt.Errorf("no layer dir in mounts %v", mounts)
	}
	if _, err := os.Stat(filepath.Join(dir, erofsLayerMarker)); err != nil {
		return "", fmt.Errorf("%s is not an erofs snapshot dir: %w", dir, err)
	}
	return dir, nil
}

// replaceDanglingPlacedLinks replaces the layer.erofs of every snapshot
// under snapshotsDir that links into layoutDir and no longer resolves with
// an empty file, and returns how many it replaced.
//
// A placed layer.erofs links into the payload, which belongs to the rootfs:
// after an upgrade to a release whose payload no longer ships a blob, the
// link dangles. containerd cannot remove such a snapshot. Before it removes
// a committed snapshot, the erofs snapshotter opens its layer.erofs to clear
// IMMUTABLE_FL; the open fails, and the GC pass stops there, so no unused
// erofs snapshot after it is ever removed. A snapshot whose blob is gone
// cannot be mounted either way, and only the payload's image records use
// placed snapshots. A record whose snapshot still links is one of an image
// the copy before the reboot did not finish, whose manifest is therefore
// still a link too (copyLinks, stageManifest): registration deletes it. So the empty file
// loses nothing and lets the GC remove the snapshot once registration has
// deleted the stale records.
func replaceDanglingPlacedLinks(snapshotsDir, layoutDir string) (int, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	payload := filepath.Clean(layoutDir) + string(filepath.Separator)
	var errs []error
	replaced := 0
	for _, e := range entries {
		link := filepath.Join(snapshotsDir, e.Name(), erofsLayerFile)
		target, err := os.Readlink(link)
		if err != nil || !strings.HasPrefix(filepath.Clean(target), payload) {
			continue
		}
		if _, err := os.Stat(link); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := replaceWithEmptyFile(link); err != nil {
			errs = append(errs, err)
			continue
		}
		replaced++
	}
	return replaced, errors.Join(errs...)
}

// replaceWithEmptyFile atomically replaces path with an empty file.
func replaceWithEmptyFile(path string) error {
	return replaceAtomically(path, func(tmp string) error {
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		return f.Close()
	})
}

// replaceAtomically replaces path with the file write creates at tmp,
// beside it (tempPath), and syncs the directory: a crash leaves path as
// it was or the whole new file. tmp is removed when anything fails.
func replaceAtomically(path string, write func(tmp string) error) error {
	unique, err := uniquePart()
	if err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	tmp := tempPath(path, unique)
	err = write(tmp)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// tempPath names the temporary file replaceAtomically writes for path:
// ".<name>-<unique>" beside it.
func tempPath(path, unique string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-"+unique)
}

// tempFor returns the name of the file a temporary file of tempPath's,
// named name, stands in for.
func tempFor(name string) (string, bool) {
	n := len(name) - base64.RawURLEncoding.EncodedLen(uniqueBytes) - 1
	if n < 2 || name[0] != '.' || name[n] != '-' {
		return "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(name[n+1:]); err != nil {
		return "", false
	}
	return name[1:n], true
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// isErofsLayer reports whether a media type selects containerd's native
// erofs handling: it must end in ".erofs" and carry no "+suffix"
// (containerd's erofs differ, isErofsMediaType).
func isErofsLayer(mt string) bool {
	base, _, hasExt := strings.Cut(mt, "+")
	return !hasExt && strings.HasSuffix(base, ".erofs")
}

// uniqueBytes is how many random bytes uniquePart encodes.
const uniqueBytes = 8

// uniquePart returns a random name part for a snapshot key or a temporary
// file.
func uniquePart() (string, error) {
	var b [uniqueBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A fixed key would collide with a leftover prepare from an
		// earlier boot, and Prepare's AlreadyExists is read as "someone
		// else placed it" -- so we would label the manifest with a
		// chainID that has no committed snapshot.
		return "", fmt.Errorf("random name: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// readImageConfig reads an image config blob out of the layout.
func readImageConfig(layoutDir string, d ocispec.Descriptor) (*ocispec.Image, error) {
	b, err := os.ReadFile(blobPath(layoutDir, d))
	if err != nil {
		return nil, err
	}
	var cfg ocispec.Image
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", d.Digest, err)
	}
	return &cfg, nil
}
