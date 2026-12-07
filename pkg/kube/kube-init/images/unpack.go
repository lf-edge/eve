// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"fmt"
	"os"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/labels"
	"github.com/containerd/containerd/v2/pkg/rootfs"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sys/unix"
)

// unpackImage unpacks image name from the layers in the content store into
// erofs snapshots, which copies them instead of pointing at them. It is
// how the migration converts an overlayfs image, and registration's
// fallback when placing a payload image fails.
//
// It unpacks the way containerd's Image.Unpack does (client/image.go),
// except that each layer is synced to disk before its snapshot is
// committed. Neither mkfs.erofs nor the EROFS differ syncs the layer file,
// and diff.WithSyncFs does not help: the differ ignores it. The commit
// lands in containerd's synced metadata, so without the sync a power loss
// could leave a committed snapshot whose layer.erofs is short, which the
// next unpack would skip as present.
func unpackImage(ctx context.Context, client *containerd.Client, name string) error {
	ctx, done, err := client.WithLease(ctx)
	if err != nil {
		return fmt.Errorf("create lease: %w", err)
	}
	defer func() { _ = done(ctx) }()

	img, err := client.GetImage(ctx, name)
	if err != nil {
		return fmt.Errorf("get image: %w", err)
	}
	cs := client.ContentStore()
	manifest, err := ctrdimages.Manifest(ctx, cs, img.Target(), img.Platform())
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	diffIDs, err := ctrdimages.RootFS(ctx, cs, manifest.Config)
	if err != nil {
		return fmt.Errorf("read rootfs: %w", err)
	}
	layers, err := imageLayers(manifest, diffIDs)
	if err != nil {
		return err
	}
	applier := syncingApplier{Applier: client.DiffService(), syncfs: func() error {
		return syncFilesystem(containerdRoot)
	}}
	return unpackLayers(ctx, layers, client.SnapshotService(erofsSnapshotter), applier, cs,
		manifest.Config.Digest)
}

// imageLayers pairs the manifest's layers with the config's diff IDs, as
// containerd's unpack does.
func imageLayers(manifest ocispec.Manifest, diffIDs []digest.Digest) ([]rootfs.Layer, error) {
	var blobs []ocispec.Descriptor
	for _, l := range manifest.Layers {
		if ctrdimages.IsLayerType(l.MediaType) {
			blobs = append(blobs, l)
		}
	}
	if len(diffIDs) != len(blobs) {
		return nil, errors.New("mismatched image rootfs and manifest layers")
	}
	layers := make([]rootfs.Layer, len(diffIDs))
	for i := range diffIDs {
		layers[i] = rootfs.Layer{
			Blob: blobs[i],
			Diff: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: diffIDs[i]},
		}
	}
	return layers, nil
}

// unpackLayers applies layers one by one into sn, a layer whose snapshot
// exists already being kept, labels each applied blob with its
// uncompressed digest, and finally points config at the top of the chain
// so the GC keeps the snapshots.
func unpackLayers(ctx context.Context, layers []rootfs.Layer, sn snapshots.Snapshotter,
	a diff.Applier, cs content.Store, config digest.Digest) error {
	var chain []digest.Digest
	for _, layer := range layers {
		unpacked, err := rootfs.ApplyLayerWithOpts(ctx, layer, chain, sn, a, nil, nil)
		if err != nil {
			return fmt.Errorf("apply layer %s: %w", layer.Diff.Digest, err)
		}
		if unpacked {
			info := content.Info{Digest: layer.Blob.Digest,
				Labels: map[string]string{labels.LabelUncompressed: layer.Diff.Digest.String()}}
			if _, err := cs.Update(ctx, info, "labels."+labels.LabelUncompressed); err != nil {
				return fmt.Errorf("label layer %s: %w", layer.Blob.Digest, err)
			}
		}
		chain = append(chain, layer.Diff.Digest)
	}
	label := gcSnapshotLabelPrefix + erofsSnapshotter
	info := content.Info{Digest: config, Labels: map[string]string{label: identity.ChainID(chain).String()}}
	if _, err := cs.Update(ctx, info, "labels."+label); err != nil {
		return fmt.Errorf("label config %s: %w", config, err)
	}
	return nil
}

// syncFilesystem flushes the filesystem that holds dir.
func syncFilesystem(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return fmt.Errorf("syncfs %s: %w", dir, err)
	}
	return nil
}

// syncingApplier syncs the filesystem after each Apply. ApplyLayerWithOpts
// commits the snapshot only once Apply has returned.
type syncingApplier struct {
	diff.Applier
	syncfs func() error
}

func (a syncingApplier) Apply(ctx context.Context, desc ocispec.Descriptor, mounts []mount.Mount,
	opts ...diff.ApplyOpt) (ocispec.Descriptor, error) {
	d, err := a.Applier.Apply(ctx, desc, mounts, opts...)
	if err != nil {
		return d, err
	}
	if err := a.syncfs(); err != nil {
		return ocispec.Descriptor{}, err
	}
	return d, nil
}
