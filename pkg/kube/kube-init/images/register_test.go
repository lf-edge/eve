// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// The gc.ref.content.* labels on a manifest are the only thing keeping its
// config and layers reachable once the import lease drops. Getting the set
// wrong is invisible on the boot that writes it: the images work, then GC
// runs and every affected blob disappears, leaving image records whose
// content is gone -- on a device with no path to a registry.
func TestGcRefLabels(t *testing.T) {
	children := []ocispec.Descriptor{
		{Digest: digest.FromString("config")},
		{Digest: digest.FromString("layer0")},
		{Digest: digest.FromString("layer1")},
	}
	labels := gcRefLabels(children)

	if len(labels) != len(children) {
		t.Fatalf("%d labels for %d children: %v", len(labels), len(children), labels)
	}
	// Indices start at 0 and are dense: containerd walks
	// gc.ref.content.<n> by prefix, so a gap costs nothing but a
	// duplicate key silently drops a child.
	for i, c := range children {
		key := fmt.Sprintf("containerd.io/gc.ref.content.%d", i)
		if labels[key] != c.Digest.String() {
			t.Errorf("%s = %q, want %s", key, labels[key], c.Digest)
		}
	}
}

// Callers pass Blobs[1:] because Blobs[0] is the manifest itself, and a
// manifest that references itself is a cycle the GC follows forever. This
// pins the convention the call sites depend on.
func TestGcRefLabelsExcludesTheManifestItself(t *testing.T) {
	manifest := ocispec.Descriptor{Digest: digest.FromString("manifest")}
	blobs := []ocispec.Descriptor{
		manifest,
		{Digest: digest.FromString("config")},
		{Digest: digest.FromString("layer")},
	}
	for k, v := range gcRefLabels(blobs[1:]) {
		if v == manifest.Digest.String() {
			t.Errorf("%s names the manifest itself", k)
		}
	}
}

// fakeImageStore is an in-memory ctrdimages.Store. List ignores its
// filters; Update replaces target and labels, as containerd does when no
// fieldpaths are given.
type fakeImageStore struct {
	images      map[string]ctrdimages.Image
	syncDeletes int
}

func newFakeImageStore() *fakeImageStore {
	return &fakeImageStore{images: map[string]ctrdimages.Image{}}
}

func (f *fakeImageStore) Get(_ context.Context, name string) (ctrdimages.Image, error) {
	img, ok := f.images[name]
	if !ok {
		return ctrdimages.Image{}, errdefs.ErrNotFound
	}
	return img, nil
}

func (f *fakeImageStore) List(context.Context, ...string) ([]ctrdimages.Image, error) {
	var out []ctrdimages.Image
	for _, img := range f.images {
		out = append(out, img)
	}
	return out, nil
}

func (f *fakeImageStore) Create(_ context.Context, img ctrdimages.Image) (ctrdimages.Image, error) {
	if _, ok := f.images[img.Name]; ok {
		return ctrdimages.Image{}, errdefs.ErrAlreadyExists
	}
	f.images[img.Name] = img
	return img, nil
}

func (f *fakeImageStore) Update(_ context.Context, img ctrdimages.Image, _ ...string) (ctrdimages.Image, error) {
	if _, ok := f.images[img.Name]; !ok {
		return ctrdimages.Image{}, errdefs.ErrNotFound
	}
	f.images[img.Name] = img
	return img, nil
}

func (f *fakeImageStore) Delete(ctx context.Context, name string, opts ...ctrdimages.DeleteOpt) error {
	var do ctrdimages.DeleteOptions
	for _, o := range opts {
		if err := o(ctx, &do); err != nil {
			return err
		}
	}
	if do.Synchronous {
		f.syncDeletes++
	}
	if _, ok := f.images[name]; !ok {
		return errdefs.ErrNotFound
	}
	delete(f.images, name)
	return nil
}

// Every payload record carries the payload label and CRI's pin: kubelet's
// image GC skips a pinned image, and deleting a payload record frees
// nothing, its layers being in the payload, while only the next IMPORTING
// brings it back. Update without fieldpaths replaces the labels, so a
// record that exists already must come out repointed with both.
func TestPutImagePinsRecord(t *testing.T) {
	const (
		created = "quay.io/kubevirt/virt-api:v1.7.3"
		updated = "quay.io/kubevirt/virt-launcher:v1.7.3"
	)
	wantLabels := map[string]string{
		payloadLabel:               payloadLabelValue,
		"io.cri-containerd.pinned": "pinned",
	}
	fs := newFakeImageStore()
	fs.images[updated] = ctrdimages.Image{Name: updated,
		Target: ocispec.Descriptor{Digest: digest.FromString("old")}}
	desc := ocispec.Descriptor{Digest: digest.FromString("new")}

	for _, name := range []string{created, updated} {
		if err := putImage(context.Background(), fs, name, desc); err != nil {
			t.Fatal(err)
		}
		got := fs.images[name]
		if got.Target.Digest != desc.Digest {
			t.Errorf("%s: target = %s, want %s", name, got.Target.Digest, desc.Digest)
		}
		if !maps.Equal(got.Labels, wantLabels) {
			t.Errorf("%s: labels = %v, want %v", name, got.Labels, wantLabels)
		}
	}
}

func TestRemoveStalePayloadRecords(t *testing.T) {
	fs := newFakeImageStore()
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	fs.images["a"] = ctrdimages.Image{Name: "a", Labels: labelled}
	fs.images["b"] = ctrdimages.Image{Name: "b", Labels: labelled}
	fs.images["c"] = ctrdimages.Image{Name: "c"}

	n, err := removeStalePayloadRecords(context.Background(), fs, map[string]struct{}{"a": {}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("removed %d, want 1", n)
	}
	if _, ok := fs.images["a"]; !ok {
		t.Error("a (kept) was removed")
	}
	if _, ok := fs.images["c"]; !ok {
		t.Error("c (unlabelled) was removed")
	}
	if _, ok := fs.images["b"]; ok {
		t.Error("b (stale) still present")
	}
}

// failingDeletes is a fakeImageStore whose Delete fails for the names in
// err, and whose List returns the records sorted by name.
type failingDeletes struct {
	*fakeImageStore
	err map[string]error
}

func (s failingDeletes) List(ctx context.Context, filters ...string) ([]ctrdimages.Image, error) {
	imgs, err := s.fakeImageStore.List(ctx, filters...)
	slices.SortFunc(imgs, func(a, b ctrdimages.Image) int { return strings.Compare(a.Name, b.Name) })
	return imgs, err
}

func (s failingDeletes) Delete(ctx context.Context, name string, opts ...ctrdimages.DeleteOpt) error {
	if err := s.err[name]; err != nil {
		return err
	}
	return s.fakeImageStore.Delete(ctx, name, opts...)
}

// One record that cannot be deleted does not keep the others: each is
// tried, and every failure is returned.
func TestRemoveStalePayloadRecordsContinuesPastErrors(t *testing.T) {
	fs := failingDeletes{fakeImageStore: newFakeImageStore(),
		err: map[string]error{"b": errors.New("context deadline exceeded")}}
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	for _, name := range []string{"a", "b", "c"} {
		fs.images[name] = ctrdimages.Image{Name: name, Labels: labelled}
	}

	n, err := removeStalePayloadRecords(context.Background(), fs, nil)
	if err == nil || !strings.Contains(err.Error(), "delete b") {
		t.Errorf("err = %v, want the failure to delete b", err)
	}
	if n != 2 {
		t.Errorf("removed %d, want 2", n)
	}
	if _, ok := fs.images["b"]; !ok || len(fs.images) != 1 {
		t.Errorf("left %v, want only b", slices.Collect(maps.Keys(fs.images)))
	}
}

// Registration probes containerd the same way as the migration, and gives
// up the same way.
func TestRegisterLayoutUnreachableContainerd(t *testing.T) {
	list := filepath.Join(t.TempDir(), "upstream-images.list")
	if err := os.WriteFile(list, []byte("docker.io/library/alpine:3.21@sha256:"+
		"56fa17d2a7e7f168a043a2712e63aed1f8543aeafdcee47c58dcffe38ed51099\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for kind, socket := range unreachableSockets(t) {
		t.Run(kind, func(t *testing.T) {
			err := returnsWithin(t, 10*time.Second, func() error {
				return registerLayout(context.Background(), socket, "testdata/layout", list)
			})
			if err == nil || !strings.Contains(err.Error(), "containerd not reachable") {
				t.Errorf("err = %v, want containerd not reachable", err)
			}
		})
	}
}
