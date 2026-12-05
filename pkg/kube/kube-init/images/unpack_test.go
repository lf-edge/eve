// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/labels"
	"github.com/containerd/containerd/v2/pkg/rootfs"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// unpackFixture fakes what unpackImage drives: the erofs snapshotter,
// the differ, which writes layer.erofs into the snapshot directory as
// containerd's EROFS differ does, and the content store. events logs, in
// order, each Apply, syncfs and Commit.
type unpackFixture struct {
	sn     *fakeSnapshotter
	cs     *fakeContentStore
	layers []rootfs.Layer
	config digest.Digest
	events []string
	// syncErr is what the n-th syncfs (1-based) returns.
	syncErr map[int]error
	syncs   int
}

func newUnpackFixture(t *testing.T, nLayers int) *unpackFixture {
	t.Helper()
	f := &unpackFixture{
		sn:      newFakeSnapshotter(t.TempDir()),
		cs:      &fakeContentStore{labels: map[digest.Digest]map[string]string{}},
		config:  digest.FromString("config"),
		syncErr: map[int]error{},
	}
	for i := range nLayers {
		f.layers = append(f.layers, rootfs.Layer{
			Blob: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip,
				Digest: digest.FromString("blob " + string(rune('a'+i)))},
			Diff: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer,
				Digest: digest.FromString("diff " + string(rune('a'+i)))},
		})
	}
	return f
}

func (f *unpackFixture) log(e string) { f.events = append(f.events, e) }

// chainID returns the chainID of the first n layers.
func (f *unpackFixture) chainID(n int) string {
	var chain []digest.Digest
	for _, l := range f.layers[:n] {
		chain = append(chain, l.Diff.Digest)
	}
	return identity.ChainID(chain).String()
}

func (f *unpackFixture) run() error {
	applier := syncingApplier{
		Applier: fixtureApplier{f: f},
		syncfs: func() error {
			f.syncs++
			f.log("syncfs")
			return f.syncErr[f.syncs]
		},
	}
	return unpackLayers(context.Background(), f.layers, fixtureSnapshotter{f.sn, f}, applier, f.cs, f.config)
}

type fixtureApplier struct{ f *unpackFixture }

func (a fixtureApplier) Apply(_ context.Context, desc ocispec.Descriptor, mounts []mount.Mount,
	_ ...diff.ApplyOpt) (ocispec.Descriptor, error) {
	a.f.log("apply " + desc.Digest.String())
	dir, err := mountsToLayer(mounts)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, erofsLayerFile), []byte("erofs"), 0644); err != nil {
		return ocispec.Descriptor{}, err
	}
	for _, l := range a.f.layers {
		if l.Blob.Digest == desc.Digest {
			return l.Diff, nil
		}
	}
	return ocispec.Descriptor{}, errors.New("unknown blob")
}

type fixtureSnapshotter struct {
	*fakeSnapshotter
	f *unpackFixture
}

func (s fixtureSnapshotter) Commit(ctx context.Context, name, key string, opts ...snapshots.Opt) error {
	s.f.log("commit " + name)
	return s.fakeSnapshotter.Commit(ctx, name, key, opts...)
}

// mkfs.erofs and containerd's EROFS differ write a layer without syncing
// it, while the snapshot's commit lands in containerd's synced metadata.
// Each layer is synced after it is written and before it is committed, so
// a power loss cannot leave a committed snapshot whose layer.erofs is
// short.
func TestUnpackLayersSyncsEachLayerBeforeItsCommit(t *testing.T) {
	f := newUnpackFixture(t, 2)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"apply " + f.layers[0].Blob.Digest.String(), "syncfs", "commit " + f.chainID(1),
		"apply " + f.layers[1].Blob.Digest.String(), "syncfs", "commit " + f.chainID(2),
	}
	if !slices.Equal(f.events, want) {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(f.events, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range f.layers {
		if got := f.cs.labels[l.Blob.Digest][labels.LabelUncompressed]; got != l.Diff.Digest.String() {
			t.Errorf("blob %s: %s = %q, want %s", l.Blob.Digest, labels.LabelUncompressed, got, l.Diff.Digest)
		}
	}
	if got := f.cs.labels[f.config][gcSnapshotLabelPrefix+erofsSnapshotter]; got != f.chainID(2) {
		t.Errorf("config label = %q, want the top of the chain %s", got, f.chainID(2))
	}
}

// A committed snapshot is durable, so one an interrupted conversion
// committed is used as it is, as containerd's own unpack does.
func TestUnpackLayersKeepsCommittedLayers(t *testing.T) {
	f := newUnpackFixture(t, 2)
	f.sn.committed[f.chainID(1)] = ""

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	want := []string{"apply " + f.layers[1].Blob.Digest.String(), "syncfs", "commit " + f.chainID(2)}
	if !slices.Equal(f.events, want) {
		t.Errorf("events %v, want %v", f.events, want)
	}
	if _, ok := f.cs.labels[f.layers[0].Blob.Digest][labels.LabelUncompressed]; ok {
		t.Error("the layer that was not applied got the uncompressed label")
	}
	if got := f.cs.labels[f.config][gcSnapshotLabelPrefix+erofsSnapshotter]; got != f.chainID(2) {
		t.Errorf("config label = %q, want %s", got, f.chainID(2))
	}
}

// A layer that cannot be synced is not committed: its prepared snapshot
// goes, and the image keeps no reference to a chain it does not have.
func TestUnpackLayersFailedSyncCommitsNothing(t *testing.T) {
	f := newUnpackFixture(t, 2)
	f.syncErr[1] = errors.New("input/output error")

	if err := f.run(); err == nil {
		t.Fatal("no error for a failed sync")
	}
	if slices.ContainsFunc(f.events, func(e string) bool { return strings.HasPrefix(e, "commit ") }) {
		t.Errorf("committed after a failed sync: %v", f.events)
	}
	if n := len(f.sn.committed) + len(f.sn.prepared); n != 0 {
		t.Errorf("%d snapshot(s) left", n)
	}
	if _, ok := f.cs.labels[f.config][gcSnapshotLabelPrefix+erofsSnapshotter]; ok {
		t.Error("config labelled with a chain that was not unpacked")
	}
}

// The layers are the manifest's, paired with the config's diff IDs; a
// manifest entry that is not a layer is skipped, and a count that differs
// is an error, as in containerd's own unpack.
func TestImageLayers(t *testing.T) {
	l0 := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: digest.FromString("l0")}
	l1 := ocispec.Descriptor{MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip",
		Digest: digest.FromString("l1")}
	other := ocispec.Descriptor{MediaType: "application/vnd.in-toto+json", Digest: digest.FromString("x")}
	d0, d1 := digest.FromString("d0"), digest.FromString("d1")
	manifest := ocispec.Manifest{Layers: []ocispec.Descriptor{l0, other, l1}}

	layers, err := imageLayers(manifest, []digest.Digest{d0, d1})
	if err != nil {
		t.Fatal(err)
	}
	want := []rootfs.Layer{
		{Blob: l0, Diff: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: d0}},
		{Blob: l1, Diff: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: d1}},
	}
	if !slices.EqualFunc(layers, want, func(a, b rootfs.Layer) bool {
		return a.Blob.Digest == b.Blob.Digest && a.Diff.Digest == b.Diff.Digest &&
			a.Diff.MediaType == b.Diff.MediaType
	}) {
		t.Errorf("layers = %+v, want %+v", layers, want)
	}
	if _, err := imageLayers(manifest, []digest.Digest{d0}); err == nil {
		t.Error("no error for one diff ID per two layers")
	}
}

func TestSyncFilesystem(t *testing.T) {
	if err := syncFilesystem(t.TempDir()); err != nil {
		t.Error(err)
	}
	if err := syncFilesystem(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("no error for a missing directory")
	}
}
