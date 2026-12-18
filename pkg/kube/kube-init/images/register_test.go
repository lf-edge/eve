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
// image GC skips a pinned image, and only the next IMPORTING would bring
// back a payload record it deleted. Update without fieldpaths replaces the
// labels, so a record that exists already must come out repointed with
// both.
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

// A name the payload now points at another image takes CRI's ID record of
// the image it named along: that record has no payload label and no
// repository, so nothing else would find it, and it would keep the image,
// a copy on /persist included, forever. One another name still uses
// stays, and so does that of an image a name keeps.
func TestPutImageDropsTheFormerImagesID(t *testing.T) {
	fs := newFakeImageStore()
	add := func(image string, names ...string) ctrdimages.Image {
		id := criImageID(image)
		fs.images[id.Name] = id
		for _, name := range names {
			fs.images[name] = ctrdimages.Image{Name: name, Target: id.Target}
		}
		return id
	}
	former := add("m1", "n:v1")
	shared := add("shared", "s:v1", "someone/s:latest")
	same := add("same", "same:v1")
	m2 := ocispec.Descriptor{Digest: digest.FromString("m2")}

	for name, target := range map[string]ocispec.Descriptor{
		"n:v1": m2, "s:v1": m2, "same:v1": same.Target,
	} {
		if err := putImage(context.Background(), fs, name, target); err != nil {
			t.Fatal(err)
		}
	}
	if got := fs.images["n:v1"].Target.Digest; got != m2.Digest {
		t.Errorf("n:v1 points at %s, want %s", got, m2.Digest)
	}
	if _, ok := fs.images[former.Name]; ok {
		t.Errorf("%s (the image n:v1 named before) still present", former.Name)
	}
	for _, id := range []ctrdimages.Image{shared, same} {
		if _, ok := fs.images[id.Name]; !ok {
			t.Errorf("%s (still named) was removed", id.Name)
		}
	}
}

func TestRemoveStalePayloadRecords(t *testing.T) {
	fs := newFakeImageStore()
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	aID, bID := criImageID("a"), criImageID("b")
	fs.images["a"] = ctrdimages.Image{Name: "a", Labels: labelled, Target: aID.Target}
	fs.images["b"] = ctrdimages.Image{Name: "b", Labels: labelled, Target: bID.Target}
	fs.images["c"] = ctrdimages.Image{Name: "c"}
	fs.images[aID.Name], fs.images[bID.Name] = aID, bID

	n, err := removeStalePayloadRecords(context.Background(), fs, map[string]struct{}{"a": {}}, notCopied)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("removed %d, want 2", n)
	}
	for _, name := range []string{"a", aID.Name, "c"} {
		if _, ok := fs.images[name]; !ok {
			t.Errorf("%s (kept, its image ID, unlabelled) was removed", name)
		}
	}
	for _, name := range []string{"b", bID.Name} {
		if _, ok := fs.images[name]; ok {
			t.Errorf("%s (stale, its image ID) still present", name)
		}
	}
}

// criImageID is the record CRI adds, when containerd starts, for the image
// whose manifest is named by image: named by the image ID, the config's
// digest.
func criImageID(image string) ctrdimages.Image {
	return ctrdimages.Image{
		Name:   digest.FromString("config of " + image).String(),
		Labels: map[string]string{"io.cri-containerd.image": "managed"},
		Target: ocispec.Descriptor{Digest: digest.FromString(image)},
	}
}

// An image ID record goes with its image's last name, and first: if it
// cannot be deleted, the image keeps its names, so the next run finds it
// again. One another name still uses stays.
func TestRemoveImagesDeletesImageIDRecords(t *testing.T) {
	fs := failingDeletes{fakeImageStore: newFakeImageStore(), err: map[string]error{}}
	add := func(image string, names ...string) ctrdimages.Image {
		id := criImageID(image)
		fs.images[id.Name] = id
		for _, name := range names {
			fs.images[name] = ctrdimages.Image{Name: name, Target: id.Target}
		}
		return id
	}
	gone := add("gone", "gone:v1", "gone@sha256:1")
	shared := add("shared", "shared:v1", "shared:latest")
	stuck := add("stuck", "stuck:v1")
	fs.err[stuck.Name] = errors.New("context deadline exceeded")

	n, err := removeImages(context.Background(), fs,
		map[string]struct{}{"gone:v1": {}, "gone@sha256:1": {}, "shared:v1": {}, "stuck:v1": {}})
	if err == nil || !strings.Contains(err.Error(), "delete "+stuck.Name) {
		t.Errorf("err = %v, want the failure to delete %s", err, stuck.Name)
	}
	if n != 4 {
		t.Errorf("removed %d, want 4", n)
	}
	want := []string{shared.Name, "shared:latest", stuck.Name, "stuck:v1"}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(fs.images)); !slices.Equal(got, want) {
		t.Errorf("left %v, want %v (%s gone)", got, want, gone.Name)
	}
}

func notCopied(digest.Digest) bool { return false }

// A stale record whose image was copied to /persist is a previous
// release's image the cluster may still run: it stays until the component
// pass has replaced it. A stale record of links goes, and a record that is
// not the payload's is never touched.
func TestRemoveStalePayloadRecordsKeepsCopies(t *testing.T) {
	fs := newFakeImageStore()
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	copiedTarget := ocispec.Descriptor{Digest: digest.FromString("copied manifest")}
	linkedTarget := ocispec.Descriptor{Digest: digest.FromString("linked manifest")}
	fs.images["a"] = ctrdimages.Image{Name: "a", Labels: labelled, Target: copiedTarget}
	fs.images["b"] = ctrdimages.Image{Name: "b", Labels: labelled, Target: linkedTarget}
	fs.images["c"] = ctrdimages.Image{Name: "c", Target: linkedTarget}
	copied := func(d digest.Digest) bool { return d == copiedTarget.Digest }

	n, err := removeStalePayloadRecords(context.Background(), fs, nil, copied)
	if err != nil || n != 1 {
		t.Fatalf("removed %d, err %v; want 1, nil", n, err)
	}
	if _, ok := fs.images["a"]; !ok {
		t.Error("a (copied) was removed")
	}
	if _, ok := fs.images["b"]; ok {
		t.Error("b (stale links) still present")
	}
	if _, ok := fs.images["c"]; !ok {
		t.Error("c (not the payload's) was removed")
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

	n, err := removeStalePayloadRecords(context.Background(), fs, nil, notCopied)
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
				return registerLayout(context.Background(), socket, "testdata/layout", list, true)
			})
			if err == nil || !strings.Contains(err.Error(), "containerd not reachable") {
				t.Errorf("err = %v, want containerd not reachable", err)
			}
		})
	}
}

// A copied manifest marks its image as whole on /persist, so registration
// may link a manifest or find a copy, never write one itself.
func TestStageManifest(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload-manifest")
	if err := os.WriteFile(src, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	blobs := filepath.Join(dir, "blobs")

	linked := filepath.Join(blobs, "linked")
	if err := stageManifest(src, linked); err != nil {
		t.Fatalf("absent: %v", err)
	}
	if blobKind(blobs, "linked") != "symlink" {
		t.Errorf("absent: got %s, want a link", blobKind(blobs, "linked"))
	}

	copied := filepath.Join(blobs, "copied")
	if err := os.WriteFile(copied, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stageManifest(src, copied); err != nil {
		t.Errorf("copy already there: %v", err)
	}

	dangling := filepath.Join(blobs, "dangling")
	if err := os.Symlink(filepath.Join(dir, "gone"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := stageManifest(src, dangling); err == nil {
		t.Error("dangling link: got nil, want an error (WriteBlob would copy the manifest)")
	}

	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stageManifest(src, filepath.Join(notADir, "m")); err == nil {
		t.Error("link fails: got nil, want an error")
	}
}
