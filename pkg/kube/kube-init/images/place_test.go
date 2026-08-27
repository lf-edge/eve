// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// fakeSnapshotter records what placeLayers asks of it and hands back the
// directory layout the erofs snapshotter would have created.
type fakeSnapshotter struct {
	root      string
	committed map[string]string // chainID -> parent
	prepared  map[string]string // key -> parent
	dirs      map[string]string // key -> snapshot dir
	layerDirs map[string]string // committed name -> snapshot dir
	nextID    int
	// containerd22 makes Prepare describe a snapshot with a parent as
	// containerd v2.2's erofs snapshotter does: an erofs mount per parent,
	// closest first, then a "format/mkdir/overlay" mount for the snapshot.
	// v2.1 gives that overlay alone, and both bind a parentless layer.
	containerd22 bool
	failCommit   bool
	commitExists bool
	usage        map[string]int64 // key -> Usage().Size
	removeErr    map[string]error // key -> what Remove returns instead
}

func newFakeSnapshotter(root string) *fakeSnapshotter {
	return &fakeSnapshotter{
		root:      root,
		committed: map[string]string{},
		prepared:  map[string]string{},
		dirs:      map[string]string{},
		layerDirs: map[string]string{},
	}
}

func (f *fakeSnapshotter) Stat(_ context.Context, key string) (snapshots.Info, error) {
	if parent, ok := f.committed[key]; ok {
		return snapshots.Info{Name: key, Parent: parent}, nil
	}
	return snapshots.Info{}, errdefs.ErrNotFound
}

func (f *fakeSnapshotter) Update(_ context.Context, info snapshots.Info, _ ...string) (snapshots.Info, error) {
	return info, nil
}

func (f *fakeSnapshotter) Usage(_ context.Context, key string) (snapshots.Usage, error) {
	return snapshots.Usage{Size: f.usage[key]}, nil
}

func (f *fakeSnapshotter) Mounts(context.Context, string) ([]mount.Mount, error) {
	return nil, errdefs.ErrNotImplemented
}

func (f *fakeSnapshotter) Prepare(_ context.Context, key, parent string, _ ...snapshots.Opt) ([]mount.Mount, error) {
	f.nextID++
	dir := filepath.Join(f.root, "snapshots", fmt.Sprint(f.nextID))
	if err := os.MkdirAll(filepath.Join(dir, "fs"), 0755); err != nil {
		return nil, err
	}
	// The marker the real snapshotter writes; mountsToLayer requires it.
	if err := os.WriteFile(filepath.Join(dir, erofsLayerMarker), nil, 0644); err != nil {
		return nil, err
	}
	f.prepared[key] = parent
	f.dirs[key] = dir
	if parent == "" {
		return []mount.Mount{{Type: "bind", Source: filepath.Join(dir, "fs"), Options: []string{"rw", "rbind"}}}, nil
	}
	options := []string{
		"workdir=" + filepath.Join(dir, "work"),
		"upperdir=" + filepath.Join(dir, "fs"),
	}
	if !f.containerd22 {
		return []mount.Mount{{Type: "overlay", Source: "overlay", Options: options}}, nil
	}
	var mounts []mount.Mount
	for p := parent; p != ""; p = f.committed[p] {
		mounts = append(mounts, mount.Mount{Type: "erofs",
			Source: filepath.Join(f.layerDirs[p], erofsLayerFile), Options: []string{"ro", "loop"}})
	}
	lower := "lowerdir={{ mount 0 }}"
	if len(mounts) > 1 {
		lower = fmt.Sprintf("lowerdir={{ overlay 0 %d }}", len(mounts)-1)
	}
	return append(mounts, mount.Mount{Type: "format/mkdir/overlay", Source: "overlay",
		Options: append(options, lower)}), nil
}

func (f *fakeSnapshotter) View(context.Context, string, string, ...snapshots.Opt) ([]mount.Mount, error) {
	return nil, errdefs.ErrNotImplemented
}

func (f *fakeSnapshotter) Commit(_ context.Context, name, key string, _ ...snapshots.Opt) error {
	if f.failCommit {
		return fmt.Errorf("commit refused")
	}
	if f.commitExists {
		return fmt.Errorf("commit %s: %w", name, errdefs.ErrAlreadyExists)
	}
	// The real snapshotter converts an upperdir when layer.erofs is
	// missing; placement is only correct if the file is already there.
	if _, err := os.Lstat(filepath.Join(f.dirs[key], erofsLayerFile)); err != nil {
		return fmt.Errorf("layer blob missing at commit: %w", err)
	}
	f.committed[name] = f.prepared[key]
	f.layerDirs[name] = f.dirs[key]
	delete(f.prepared, key)
	return nil
}

// Remove refuses a snapshot that is another's parent, as containerd does.
func (f *fakeSnapshotter) Remove(_ context.Context, key string) error {
	if err, ok := f.removeErr[key]; ok {
		return err
	}
	for _, m := range []map[string]string{f.committed, f.prepared} {
		for _, parent := range m {
			if parent == key {
				return fmt.Errorf("snapshot %s has a child: %w", key, errdefs.ErrFailedPrecondition)
			}
		}
	}
	if _, ok := f.committed[key]; ok {
		delete(f.committed, key)
		return nil
	}
	if _, ok := f.prepared[key]; ok {
		delete(f.prepared, key)
		return nil
	}
	return errdefs.ErrNotFound
}

func (f *fakeSnapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, _ ...string) error {
	for name, parent := range f.committed {
		if err := fn(ctx, snapshots.Info{Kind: snapshots.KindCommitted, Name: name, Parent: parent}); err != nil {
			return err
		}
	}
	for key, parent := range f.prepared {
		if err := fn(ctx, snapshots.Info{Kind: snapshots.KindActive, Name: key, Parent: parent}); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeSnapshotter) Close() error                  { return nil }
func (f *fakeSnapshotter) Cleanup(context.Context) error { return nil }

// fakeContentStore keeps only blob labels; every other method of the
// interface is left to panic if ever called.
type fakeContentStore struct {
	content.Store
	labels map[digest.Digest]map[string]string
}

// Update applies "labels.<key>" fieldpaths as containerd does: an empty or
// absent value removes the label. Without fieldpaths it replaces them all.
func (f *fakeContentStore) Update(_ context.Context, info content.Info, fieldpaths ...string) (content.Info, error) {
	if f.labels == nil {
		f.labels = map[digest.Digest]map[string]string{}
	}
	if len(fieldpaths) == 0 {
		f.labels[info.Digest] = info.Labels
		return info, nil
	}
	labels := f.labels[info.Digest]
	if labels == nil {
		labels = map[string]string{}
		f.labels[info.Digest] = labels
	}
	for _, fp := range fieldpaths {
		key, ok := strings.CutPrefix(fp, "labels.")
		if !ok {
			return content.Info{}, fmt.Errorf("fieldpath %q: %w", fp, errdefs.ErrInvalidArgument)
		}
		if v := info.Labels[key]; v != "" {
			labels[key] = v
		} else {
			delete(labels, key)
		}
	}
	return content.Info{Digest: info.Digest, Labels: labels}, nil
}

// writeLayout builds a layout holding one image with nLayers native erofs
// layers, and returns it plus the chainIDs those layers must land under.
func writeLayout(t *testing.T, dir string, nLayers int) (layoutImage, []digest.Digest) {
	t.Helper()
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) ocispec.Descriptor {
		d := digest.FromBytes(b)
		if err := os.WriteFile(filepath.Join(blobs, d.Encoded()), b, 0644); err != nil {
			t.Fatal(err)
		}
		return ocispec.Descriptor{Digest: d, Size: int64(len(b))}
	}

	var layers []ocispec.Descriptor
	var diffIDs []digest.Digest
	for i := 0; i < nLayers; i++ {
		d := write([]byte(fmt.Sprintf("erofs-layer-%d", i)))
		d.MediaType = "application/vnd.oci.image.layer.v1.erofs"
		layers = append(layers, d)
		diffIDs = append(diffIDs, d.Digest) // native layer: diffID == digest
	}
	cfgBytes, err := json.Marshal(ocispec.Image{
		RootFS: ocispec.RootFS{Type: "layers", DiffIDs: diffIDs},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := write(cfgBytes)
	cfg.MediaType = ocispec.MediaTypeImageConfig
	manBytes, err := json.Marshal(ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    cfg,
		Layers:    layers,
	})
	if err != nil {
		t.Fatal(err)
	}
	man := write(manBytes)
	man.MediaType = ocispec.MediaTypeImageManifest

	img := layoutImage{RefName: "test-image", Manifest: man,
		Blobs: append([]ocispec.Descriptor{man, cfg}, layers...)}
	return img, identity.ChainIDs(append([]digest.Digest{}, diffIDs...))
}

func TestPlaceLayersCommitsChainIDsAndLinksBlobs(t *testing.T) {
	dir := t.TempDir()
	img, chain := writeLayout(t, dir, 3)
	sn := newFakeSnapshotter(t.TempDir())
	cs := &fakeContentStore{}

	if err := placeLayers(context.Background(), sn, cs, dir, img); err != nil {
		t.Fatalf("placeLayers: %v", err)
	}

	// Every layer is committed under its chainID, chained to the previous
	// one -- these are the names CRI resolves at CreateContainer.
	if len(sn.committed) != 3 {
		t.Fatalf("committed %d snapshots, want 3", len(sn.committed))
	}
	for i, c := range chain {
		want := ""
		if i > 0 {
			want = chain[i-1].String()
		}
		got, ok := sn.committed[c.String()]
		if !ok {
			t.Fatalf("chainID %s not committed", c)
		}
		if got != want {
			t.Errorf("chainID %s parent = %q, want %q", c, got, want)
		}
	}
	if len(sn.prepared) != 0 {
		t.Errorf("%d snapshots left uncommitted", len(sn.prepared))
	}

	// Without this label on the manifest blob containerd's GC cannot see
	// the snapshots and reaps them once the import lease is released.
	got := cs.labels[img.Manifest.Digest][gcSnapshotRefLabel]
	if want := chain[len(chain)-1].String(); got != want {
		t.Errorf("gc snapshot label = %q, want the top chainID %q", got, want)
	}
}

// Every layer, not only the first, must end up as a link into the payload
// with either containerd: v2.2 describes a snapshot with parents
// differently, and a layer that cannot be linked falls back to a copy.
func TestPlaceLayersWritesSymlinksNotCopies(t *testing.T) {
	for _, containerd22 := range []bool{false, true} {
		t.Run(fmt.Sprintf("containerd22=%v", containerd22), func(t *testing.T) {
			dir := t.TempDir()
			img, chain := writeLayout(t, dir, 3)
			sn := newFakeSnapshotter(t.TempDir())
			sn.containerd22 = containerd22

			if err := placeLayers(context.Background(), sn, &fakeContentStore{}, dir, img); err != nil {
				t.Fatalf("placeLayers: %v", err)
			}
			for i, c := range chain {
				link := filepath.Join(sn.layerDirs[c.String()], erofsLayerFile)
				fi, err := os.Lstat(link)
				if err != nil {
					t.Fatalf("layer %d: %v", i, err)
				}
				// The whole point: no bytes were written into /persist.
				if fi.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("layer %d: %s is a regular file, expected a symlink into the payload", i, link)
				}
				target, err := os.Readlink(link)
				if err != nil {
					t.Fatal(err)
				}
				// blobs = [manifest, config, layer0, layer1, ...]
				if want := blobPath(dir, img.Blobs[2+i]); target != want {
					t.Errorf("layer %d: symlink -> %s, want %s", i, target, want)
				}
			}
		})
	}
}

func TestPlaceLayersSkipsLayersAlreadyPresent(t *testing.T) {
	dir := t.TempDir()
	img, chain := writeLayout(t, dir, 2)
	sn := newFakeSnapshotter(t.TempDir())
	cs := &fakeContentStore{}
	// Pretend the first layer was placed by an earlier image sharing it.
	sn.committed[chain[0].String()] = ""

	if err := placeLayers(context.Background(), sn, cs, dir, img); err != nil {
		t.Fatalf("placeLayers: %v", err)
	}
	if len(sn.dirs) != 1 {
		t.Errorf("prepared %d snapshots, want 1 (shared layer must be reused)", len(sn.dirs))
	}
	if parent := sn.committed[chain[1].String()]; parent != chain[0].String() {
		t.Errorf("second layer parent = %q, want the shared layer %q", parent, chain[0])
	}
}

func TestPlaceLayersRejectsNonErofsLayers(t *testing.T) {
	dir := t.TempDir()
	img, _ := writeLayout(t, dir, 1)
	// Rewrite the manifest with a tar layer: placement is only valid for
	// layers that are already erofs images.
	man, err := readManifest(dir, img.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	man.Layers[0].MediaType = ocispec.MediaTypeImageLayerGzip
	b, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromBytes(b)
	if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", d.Encoded()), b, 0644); err != nil {
		t.Fatal(err)
	}
	img.Manifest = ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest,
		Digest: d, Size: int64(len(b))}

	sn := newFakeSnapshotter(t.TempDir())
	cs := &fakeContentStore{}
	err = placeLayers(context.Background(), sn, cs, dir, img)
	if err == nil {
		t.Fatal("expected placement to refuse a non-erofs layer")
	}
	if len(sn.committed) != 0 {
		t.Errorf("committed %d snapshots despite refusing", len(sn.committed))
	}
}

func TestPlaceOneCleansUpWhenCommitFails(t *testing.T) {
	dir := t.TempDir()
	img, _ := writeLayout(t, dir, 1)
	sn := newFakeSnapshotter(t.TempDir())
	cs := &fakeContentStore{}
	sn.failCommit = true

	if err := placeLayers(context.Background(), sn, cs, dir, img); err == nil {
		t.Fatal("expected an error when commit fails")
	}
	if len(sn.prepared) != 0 {
		t.Errorf("%d prepared snapshots left behind after a failed commit", len(sn.prepared))
	}
}

func TestPlaceOneCleansUpWhenTheChainIDIsAlreadyCommitted(t *testing.T) {
	// Losing the race is normal -- a shared base layer, or a re-run after
	// reboot -- and costs nothing only if the prepared snapshot we no
	// longer need goes away with it.
	dir := t.TempDir()
	img, _ := writeLayout(t, dir, 1)
	sn := newFakeSnapshotter(t.TempDir())
	sn.commitExists = true

	if err := placeLayers(context.Background(), sn, &fakeContentStore{}, dir, img); err != nil {
		t.Fatalf("an already-committed chainID is not an error: %v", err)
	}
	if len(sn.prepared) != 0 {
		t.Errorf("%d prepared snapshots left behind", len(sn.prepared))
	}
}

func TestPlaceOneRejectsADanglingLayerBlob(t *testing.T) {
	// Commit converts the upperdir when layer.erofs is missing, so a
	// dangling link commits a valid-looking snapshot with an empty
	// rootfs. Failing here sends the caller to the unpack fallback.
	sn := newFakeSnapshotter(t.TempDir())
	err := placeOne(context.Background(), sn, "chain", "",
		filepath.Join(t.TempDir(), "absent.erofs"))
	if err == nil {
		t.Fatal("expected an error for a blob that does not resolve")
	}
	if len(sn.prepared) != 0 {
		t.Errorf("%d prepared snapshots left behind", len(sn.prepared))
	}
}

// An upgrade to a payload without a placed layer's blob leaves its link
// dangling, which containerd's GC cannot remove. Only those links become
// empty files: a link that resolves, a dangling link outside the payload,
// a converted layer and a snapshot without a layer are left alone.
func TestReplaceDanglingPlacedLinks(t *testing.T) {
	base := t.TempDir()
	layout := filepath.Join(base, "images")
	snaps := filepath.Join(base, "snapshots")
	present := filepath.Join(layout, "blobs", "sha256", "present")
	if err := os.MkdirAll(filepath.Dir(present), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(present, []byte("erofs"), 0644); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"1": filepath.Join(layout, "blobs", "sha256", "gone"),
		"2": present,
		"3": filepath.Join(base, "images2", "blobs", "sha256", "gone"),
	}
	for id, target := range links {
		if err := os.MkdirAll(filepath.Join(snaps, id), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(snaps, id, erofsLayerFile)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(snaps, "4"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snaps, "4", erofsLayerFile), []byte("converted"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(snaps, "5"), 0755); err != nil {
		t.Fatal(err)
	}

	n, err := replaceDanglingPlacedLinks(snaps, layout)
	if err != nil || n != 1 {
		t.Fatalf("replaced %d, err %v; want 1, nil", n, err)
	}
	fi, err := os.Lstat(filepath.Join(snaps, "1", erofsLayerFile))
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		t.Errorf("snapshot 1: %v (err %v), want an empty regular file", fi, err)
	}
	for _, id := range []string{"2", "3"} {
		got, err := os.Readlink(filepath.Join(snaps, id, erofsLayerFile))
		if err != nil || got != links[id] {
			t.Errorf("snapshot %s links to %q (err %v), want %q", id, got, err, links[id])
		}
	}
	if b, err := os.ReadFile(filepath.Join(snaps, "4", erofsLayerFile)); err != nil || string(b) != "converted" {
		t.Errorf("snapshot 4 holds %q (err %v), want it untouched", b, err)
	}
	if entries, err := os.ReadDir(filepath.Join(snaps, "1")); err != nil || len(entries) != 1 {
		t.Errorf("snapshot 1 holds %v (err %v), want layer.erofs alone", entries, err)
	}

	if n, err := replaceDanglingPlacedLinks(snaps, layout); err != nil || n != 0 {
		t.Errorf("second run replaced %d, err %v; want 0, nil", n, err)
	}
	if n, err := replaceDanglingPlacedLinks(filepath.Join(base, "missing"), layout); err != nil || n != 0 {
		t.Errorf("missing snapshots dir: replaced %d, err %v; want 0, nil", n, err)
	}
}

// The mounts are the ones containerd's erofs snapshotter returns for an
// active snapshot (v2.1.5, v2.2.10), with the paths it uses.
func TestMountsToLayer(t *testing.T) {
	dir := t.TempDir()
	snap, parent, grandparent := filepath.Join(dir, "3"), filepath.Join(dir, "2"), filepath.Join(dir, "1")
	for _, d := range []string{snap, parent, grandparent} {
		if err := os.MkdirAll(filepath.Join(d, "fs"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, erofsLayerMarker), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	bare := filepath.Join(dir, "not-erofs")
	if err := os.MkdirAll(filepath.Join(bare, "fs"), 0755); err != nil {
		t.Fatal(err)
	}
	erofs := func(d string) mount.Mount {
		return mount.Mount{Type: "erofs", Source: filepath.Join(d, "layer.erofs"), Options: []string{"ro", "loop"}}
	}
	overlay := func(mtype string, options ...string) mount.Mount {
		return mount.Mount{Type: mtype, Source: "overlay", Options: options}
	}
	work, upper := "workdir="+filepath.Join(snap, "work"), "upperdir="+filepath.Join(snap, "fs")

	for _, tc := range []struct {
		name    string
		mounts  []mount.Mount
		want    string
		wantErr bool
	}{
		{
			name:   "bind mount of a parentless layer",
			mounts: []mount.Mount{{Type: "bind", Source: filepath.Join(snap, "fs"), Options: []string{"rw", "rbind"}}},
			want:   snap,
		},
		{
			name:   "v2.1 overlay uses the upperdir's parent",
			mounts: []mount.Mount{overlay("overlay", work, upper, "lowerdir="+filepath.Join(parent, "fs"))},
			want:   snap,
		},
		{
			name:   "v2.2 one parent, then the snapshot's overlay",
			mounts: []mount.Mount{erofs(parent), overlay("format/mkdir/overlay", work, upper, "lowerdir={{ mount 0 }}")},
			want:   snap,
		},
		{
			name: "v2.2 two parents, then the snapshot's overlay",
			mounts: []mount.Mount{erofs(parent), erofs(grandparent),
				overlay("format/mkdir/overlay", work, upper, "lowerdir={{ overlay 0 1 }}")},
			want: snap,
		},
		{
			name: "v2.2 block mode puts the snapshot first",
			mounts: []mount.Mount{
				{Type: "mkfs/ext4", Source: filepath.Join(snap, "rwlayer.img"), Options: []string{"rw", "loop"}},
				erofs(parent),
				overlay("format/mkdir/overlay", "workdir={{ mount 0 }}/work", "upperdir={{ mount 0 }}/upper",
					"lowerdir={{ mount 1 }}"),
			},
			want: snap,
		},
		{
			name:    "overlay without an upperdir is refused",
			mounts:  []mount.Mount{erofs(parent), erofs(grandparent), overlay("format/mkdir/overlay", "lowerdir={{ overlay 0 1 }}")},
			wantErr: true,
		},
		{
			name:    "directory without the erofs marker is refused",
			mounts:  []mount.Mount{{Type: "bind", Source: filepath.Join(bare, "fs")}},
			wantErr: true,
		},
		{
			name:    "unknown mount type is refused",
			mounts:  []mount.Mount{{Type: "9p", Source: "/somewhere"}},
			wantErr: true,
		},
		{
			name:    "no mounts",
			mounts:  nil,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mountsToLayer(tc.mounts)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsErofsLayer(t *testing.T) {
	// Mirrors containerd's isErofsMediaType.
	for mt, want := range map[string]bool{
		"application/vnd.oci.image.layer.v1.erofs":      true,
		"application/vnd.oci.image.layer.v1.erofs+gzip": false,
		"application/vnd.oci.image.layer.v1.tar":        false,
		"application/vnd.oci.image.layer.v1.tar+gzip":   false,
	} {
		if got := isErofsLayer(mt); got != want {
			t.Errorf("isErofsLayer(%q) = %v, want %v", mt, got, want)
		}
	}
}
