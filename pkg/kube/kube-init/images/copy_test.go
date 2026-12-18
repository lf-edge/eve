// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ctrdimages "github.com/containerd/containerd/v2/core/images"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type copyEnv struct {
	layout, blobs, snaps string
	imgs                 []layoutImage
	data                 map[string][]byte // hex -> bytes
}

// newCopyEnv lays out the way registration does: payload blobs in
// layout/blobs/sha256, absolute links in the content store, one snapshot
// per layer whose layer.erofs links into the payload. Two images share
// layer "shared".
func newCopyEnv(t *testing.T) *copyEnv {
	t.Helper()
	root := t.TempDir()
	e := &copyEnv{
		layout: filepath.Join(root, "images"),
		blobs:  filepath.Join(root, "content"),
		snaps:  filepath.Join(root, "snapshots"),
		data:   map[string][]byte{},
	}
	for _, d := range []string{filepath.Join(e.layout, "blobs", "sha256"), e.blobs, e.snaps} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	desc := func(name string) ocispec.Descriptor {
		b := []byte("payload of " + name)
		d := digest.FromBytes(b)
		e.data[d.Encoded()] = b
		if err := os.WriteFile(blobPath(e.layout, ocispec.Descriptor{Digest: d}), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return ocispec.Descriptor{Digest: d, Size: int64(len(b))}
	}
	shared := desc("shared")
	e.imgs = []layoutImage{
		{RefName: "a", Blobs: []ocispec.Descriptor{desc("manifest-a"), desc("config-a"), shared, desc("layer-a")}},
		{RefName: "b", Blobs: []ocispec.Descriptor{desc("manifest-b"), desc("config-b"), shared, desc("layer-b")}},
	}
	return e
}

func (e *copyEnv) linkBlob(t *testing.T, d ocispec.Descriptor) string {
	t.Helper()
	p := filepath.Join(e.blobs, d.Digest.Encoded())
	if err := os.Symlink(blobPath(e.layout, d), p); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *copyEnv) linkSnapshot(t *testing.T, id string, d ocispec.Descriptor) string {
	t.Helper()
	dir := filepath.Join(e.snaps, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, erofsLayerFile)
	if err := os.Symlink(blobPath(e.layout, d), p); err != nil {
		t.Fatal(err)
	}
	return p
}

// registerAll links every blob and gives every layer (blobs 2 on) a snapshot.
func (e *copyEnv) registerAll(t *testing.T) (blobs, layers []string) {
	t.Helper()
	seen := map[digest.Digest]bool{}
	for _, img := range e.imgs {
		for i, b := range img.Blobs {
			if seen[b.Digest] {
				continue
			}
			seen[b.Digest] = true
			blobs = append(blobs, e.linkBlob(t, b))
			if i >= 2 {
				layers = append(layers, e.linkSnapshot(t, "s-"+b.Digest.Encoded(), b))
			}
		}
	}
	return blobs, layers
}

func (e *copyEnv) total() int64 {
	var n int64
	for _, b := range e.data {
		n += int64(len(b))
	}
	return n
}

// spaceOf is a statfs that reports avail bytes free on a filesystem of
// size bytes.
func spaceOf(avail, size uint64) func(string) (uint64, uint64, error) {
	return func(string) (uint64, uint64, error) { return avail, size, nil }
}

// plenty is room for any test's copy.
var plenty = spaceOf(1<<40, 0)

func isLink(t *testing.T, p string) bool {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()&os.ModeSymlink != 0
}

func TestCopyLinksTurnsPayloadLinksIntoFiles(t *testing.T) {
	e := newCopyEnv(t)
	blobs, layers := e.registerAll(t)
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range blobs {
		if isLink(t, p) {
			t.Errorf("%s is still a link", p)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != string(e.data[filepath.Base(p)]) {
			t.Errorf("%s: %q, %v", p, got, err)
		}
	}
	for _, p := range layers {
		if isLink(t, p) {
			t.Errorf("%s is still a link", p)
		}
		a, _ := os.Stat(p)
		hex := filepath.Base(filepath.Dir(p))[2:]
		blob, err := os.Stat(filepath.Join(e.blobs, hex))
		if err != nil || !os.SameFile(a, blob) {
			t.Errorf("%s is not hard-linked to its content blob", p)
		}
	}
	// 7 distinct blobs, 3 layers (shared, layer-a, layer-b), all hard links.
	want := CopyResult{Blobs: 7, Layers: 3, Bytes: e.total()}
	if res != want {
		t.Errorf("result %+v, want %+v", res, want)
	}
}

func TestCopyLinksLeavesOthersAlone(t *testing.T) {
	e := newCopyEnv(t)
	b := e.imgs[0].Blobs
	// regular blob, link outside the layout, dangling link into the layout
	regular := filepath.Join(e.blobs, b[0].Digest.Encoded())
	if err := os.WriteFile(regular, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	outLink := filepath.Join(e.blobs, b[1].Digest.Encoded())
	if err := os.Symlink(outside, outLink); err != nil {
		t.Fatal(err)
	}
	gone := ocispec.Descriptor{Digest: digest.FromString("gone")}
	e.imgs[0].Blobs = append(e.imgs[0].Blobs, gone)
	dangling := e.linkBlob(t, gone)
	emptySnap := filepath.Join(e.snaps, "empty")
	if err := os.MkdirAll(emptySnap, 0o755); err != nil {
		t.Fatal(err)
	}
	danglingLayer := e.linkSnapshot(t, "dangling", gone)

	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if res != (CopyResult{}) {
		t.Errorf("result %+v, want zero", res)
	}
	if got, _ := os.ReadFile(regular); string(got) != "mine" {
		t.Errorf("regular blob changed: %q", got)
	}
	for _, p := range []string{outLink, dangling, danglingLayer} {
		if !isLink(t, p) {
			t.Errorf("%s is no longer a link", p)
		}
	}
	if got, _ := os.Readlink(outLink); got != outside {
		t.Errorf("outside link now points at %s", got)
	}
	if entries, _ := os.ReadDir(emptySnap); len(entries) != 0 {
		t.Errorf("snapshot dir without layer.erofs got %d entries", len(entries))
	}
}

// Manifests come last, after every other blob and every snapshot layer.
func TestCopyLinksCopiesManifestsLast(t *testing.T) {
	e := newCopyEnv(t)
	_, layers := e.registerAll(t)
	var order []string
	orig := replaceFile
	defer func() { replaceFile = orig }()
	replaceFile = func(path string, write func(string) error) error {
		order = append(order, path)
		return orig(path, write)
	}
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err != nil {
		t.Fatal(err)
	}
	manifests := map[string]bool{}
	for _, img := range e.imgs {
		manifests[filepath.Join(e.blobs, img.Blobs[0].Digest.Encoded())] = true
	}
	first := len(order) - len(manifests)
	for i, p := range order {
		if manifests[p] != (i >= first) {
			t.Errorf("step %d of %d is %s (a manifest: %v)", i, len(order), p, manifests[p])
		}
	}
	if len(order) != 7+len(layers) {
		t.Errorf("%d steps, want %d", len(order), 7+len(layers))
	}
}

func TestCopyLinksCopiesASharedBlobOnce(t *testing.T) {
	e := newCopyEnv(t)
	shared := e.imgs[0].Blobs[2]
	e.linkBlob(t, shared)
	s1 := e.linkSnapshot(t, "one", shared)
	s2 := e.linkSnapshot(t, "two", shared)
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.Stat(s1)
	b, _ := os.Stat(s2)
	blob, _ := os.Stat(filepath.Join(e.blobs, shared.Digest.Encoded()))
	if !os.SameFile(a, b) || !os.SameFile(a, blob) {
		t.Error("the two snapshots and the blob do not share one file")
	}
	if res != (CopyResult{Blobs: 1, Layers: 2, Bytes: shared.Size}) {
		t.Errorf("result %+v", res)
	}
}

func TestCopyLinksCopiesALayerWithoutContentBlobOnce(t *testing.T) {
	e := newCopyEnv(t)
	layer := e.imgs[0].Blobs[3]
	s1 := e.linkSnapshot(t, "one", layer)
	s2 := e.linkSnapshot(t, "two", layer)
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.Stat(s1)
	b, _ := os.Stat(s2)
	if !os.SameFile(a, b) || isLink(t, s1) || isLink(t, s2) {
		t.Error("snapshots are not one shared regular file")
	}
	if res != (CopyResult{Layers: 2, Bytes: layer.Size}) {
		t.Errorf("result %+v", res)
	}
}

func TestCopyLinksResumesAPartialCopy(t *testing.T) {
	e := newCopyEnv(t)
	blobs, _ := e.registerAll(t)
	// A crashed earlier run finished the shared layer and its snapshot.
	shared := e.imgs[0].Blobs[2]
	blob := filepath.Join(e.blobs, shared.Digest.Encoded())
	snap := filepath.Join(e.snaps, "s-"+shared.Digest.Encoded(), erofsLayerFile)
	for _, p := range []string{blob, snap} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(blob, e.data[shared.Digest.Encoded()], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(blob, snap); err != nil {
		t.Fatal(err)
	}
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if err != nil {
		t.Fatal(err)
	}
	if want := (CopyResult{Blobs: len(blobs) - 1, Layers: 2, Bytes: e.total() - shared.Size}); res != want {
		t.Errorf("first run %+v, want %+v", res, want)
	}
	res, err = copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(0, 0))
	if err != nil || res != (CopyResult{}) {
		t.Errorf("second run %+v, %v", res, err)
	}
}

// The copy leaves 512 MiB above kubelet's 5% eviction floor: exactly that
// much copies, a byte less copies nothing.
func TestCopyLinksRefusesWithoutSpace(t *testing.T) {
	e := newCopyEnv(t)
	blobs, layers := e.registerAll(t)
	// Every layer has its content blob copied alongside, so need = all blobs.
	need := uint64(e.total())
	const size = 100 << 30
	floor := uint64(512<<20 + size/20)
	_, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(need+floor-1, size))
	if !errors.Is(err, ErrNotEnoughSpace) {
		t.Fatalf("err = %v, want ErrNotEnoughSpace", err)
	}
	for _, p := range append(blobs, layers...) {
		if !isLink(t, p) {
			t.Errorf("%s changed", p)
		}
	}
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(need+floor, size)); err != nil {
		t.Errorf("with exactly enough space: %v", err)
	}
}

// A layer whose content blob is a file already needs no space; one with
// no content blob needs its size once, however many snapshots link it.
func TestCopyLinksCountsLayerSpace(t *testing.T) {
	e := newCopyEnv(t)
	linked, alone := e.imgs[0].Blobs[3], e.imgs[1].Blobs[3]
	blob := filepath.Join(e.blobs, linked.Digest.Encoded())
	if err := os.WriteFile(blob, e.data[linked.Digest.Encoded()], 0o644); err != nil {
		t.Fatal(err)
	}
	e.linkSnapshot(t, "linked", linked)
	e.linkSnapshot(t, "one", alone)
	e.linkSnapshot(t, "two", alone)
	need := uint64(alone.Size)
	floor := copyFloor(0)
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(need+floor-1, 0)); !errors.Is(err, ErrNotEnoughSpace) {
		t.Fatalf("err = %v, want ErrNotEnoughSpace", err)
	}
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, spaceOf(need+floor, 0))
	if err != nil {
		t.Fatalf("with exactly enough space: %v", err)
	}
	if res != (CopyResult{Layers: 3, Bytes: alone.Size}) {
		t.Errorf("result %+v", res)
	}
}

func TestCopyLinksStopsAtTheFirstError(t *testing.T) {
	e := newCopyEnv(t)
	blobs, _ := e.registerAll(t)
	orig := replaceFile
	defer func() { replaceFile = orig }()
	boom := errors.New("disk on fire")
	calls := 0
	replaceFile = func(string, func(string) error) error {
		calls++
		return boom
	}
	_, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if !errors.Is(err, boom) || calls != 1 {
		t.Errorf("err %v after %d calls", err, calls)
	}
	for _, p := range blobs {
		if !isLink(t, p) {
			t.Errorf("%s changed", p)
		}
	}
}

func TestReplaceAtomicallyLeavesNoTempFileOnFailure(t *testing.T) {
	e := newCopyEnv(t)
	link := e.linkBlob(t, e.imgs[0].Blobs[0])
	// A directory as the source opens fine and fails in io.Copy, after the
	// temp file exists.
	if err := replaceAtomically(link, copyOf(t.TempDir())); err == nil {
		t.Fatal("expected an error")
	}
	if !isLink(t, link) {
		t.Error("link replaced")
	}
	if entries, _ := os.ReadDir(e.blobs); len(entries) != 1 {
		t.Errorf("%d entries left in %s", len(entries), e.blobs)
	}
}

// The leftovers swept are exactly replaceAtomically's temporary files of
// a content-store blob or a layer.erofs.
func TestCopyLinksRemovesLeftoverTempFiles(t *testing.T) {
	e := newCopyEnv(t)
	_, layers := e.registerAll(t)
	hex := e.imgs[0].Blobs[0].Digest.Encoded()
	unique, err := uniquePart()
	if err != nil {
		t.Fatal(err)
	}
	snap := filepath.Dir(layers[0])
	stale := []string{
		tempPath(filepath.Join(e.blobs, hex), unique),
		tempPath(filepath.Join(snap, erofsLayerFile), unique),
		tempPath(filepath.Join(snap, erofsLayerFile), "-_-_-_-_-_-"),
	}
	keep := []string{
		filepath.Join(e.blobs, ".keep-me"),
		tempPath(filepath.Join(e.blobs, "not-a-digest"), unique),
		filepath.Join(e.blobs, "."+hex+"-abc123"),
		filepath.Join(snap, ".erofslayer"),
		tempPath(filepath.Join(snap, "other"), unique),
	}
	for _, p := range append(append([]string{}, stale...), keep...) {
		if err := os.WriteFile(p, []byte("partial"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err != nil {
		t.Fatal(err)
	}
	for _, p := range stale {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s not removed: %v", p, err)
		}
	}
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed", p)
		}
	}
}

func TestCopyLinksReportsAnUnreadableLink(t *testing.T) {
	e := newCopyEnv(t)
	e.registerAll(t)
	// A directory inside the content-store position is not a link
	// (EINVAL, fine); a name too long for the filesystem is a real error.
	long := strings.Repeat("a", 300)
	e.imgs[0].Blobs = append(e.imgs[0].Blobs, ocispec.Descriptor{Digest: digest.Digest("sha256:" + long)})
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err == nil {
		t.Error("expected the Readlink error (ENAMETOOLONG) to be returned")
	}
}

// A manifest is copied only once all its image's blobs are files: here
// a's own layer is missing from the content store, so a's manifest stays a
// link, and registration does not keep a's record over another release.
func TestCopyLinksLeavesTheManifestOfAnIncompleteImage(t *testing.T) {
	e := newCopyEnv(t)
	e.registerAll(t)
	a, b := e.imgs[0], e.imgs[1]
	if err := os.Remove(filepath.Join(e.blobs, a.Blobs[3].Digest.Encoded())); err != nil {
		t.Fatal(err)
	}
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err != nil {
		t.Fatal(err)
	}
	if !isLink(t, filepath.Join(e.blobs, a.Blobs[0].Digest.Encoded())) {
		t.Error("a's manifest was copied without a's layer")
	}
	if isLink(t, filepath.Join(e.blobs, b.Blobs[0].Digest.Encoded())) {
		t.Error("b's manifest is still a link")
	}
}

// cutCopyAt runs a copy that fails at its kth step.
func (e *copyEnv) cutCopyAt(t *testing.T, k int) {
	t.Helper()
	orig := replaceFile
	defer func() { replaceFile = orig }()
	boom := errors.New("power lost")
	calls := 0
	replaceFile = func(path string, write func(string) error) error {
		if calls++; calls == k {
			return boom
		}
		return orig(path, write)
	}
	if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); !errors.Is(err, boom) {
		t.Fatalf("cut at step %d: err = %v", k, err)
	}
}

// copySteps is how many steps a whole copy of a fresh copyEnv takes.
func copySteps(t *testing.T) int {
	t.Helper()
	e := newCopyEnv(t)
	e.registerAll(t)
	res, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty)
	if err != nil {
		t.Fatal(err)
	}
	return res.Blobs + res.Layers
}

// layerFile is the layer.erofs of the snapshot registerAll made for d.
func (e *copyEnv) layerFile(d ocispec.Descriptor) string {
	return filepath.Join(e.snaps, "s-"+d.Digest.Encoded(), erofsLayerFile)
}

// A copy cut short at any step leaves no image whose manifest is a file
// with a blob or a snapshot layer that is still a link, and the next copy
// finishes the rest.
func TestCopyLinksCutAtAnyStepLeavesOnlyWholeImagesCopied(t *testing.T) {
	steps := copySteps(t)
	for k := 1; k <= steps; k++ {
		e := newCopyEnv(t)
		e.registerAll(t)
		e.cutCopyAt(t, k)
		for _, img := range e.imgs {
			if blobKind(e.blobs, img.Blobs[0].Digest.Encoded()) != "regular" {
				continue
			}
			for _, b := range img.Blobs[1:] {
				if blobKind(e.blobs, b.Digest.Encoded()) != "regular" {
					t.Errorf("cut at %d: %s's manifest is a file, blob %s is not", k, img.RefName, b.Digest)
				}
			}
			for _, l := range img.Blobs[2:] {
				if isLink(t, e.layerFile(l)) {
					t.Errorf("cut at %d: %s's manifest is a file, layer %s still links", k, img.RefName, l.Digest)
				}
			}
		}
		if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err != nil {
			t.Fatalf("cut at %d: resume: %v", k, err)
		}
		for _, img := range e.imgs {
			for _, b := range img.Blobs {
				if blobKind(e.blobs, b.Digest.Encoded()) != "regular" {
					t.Errorf("cut at %d: after the resume %s is not a file", k, b.Digest)
				}
			}
		}
	}
}

// A copy not run, cut short at any step (among them after the blobs and
// before the snapshot layers, where copying the manifests with the other
// blobs once left whole-looking images with linked layers) or finished;
// then another release boots without this payload, and its registration
// replaces the dangling layer links with empty files and deletes the
// records of images not copied. No record is kept with an empty layer.
func TestCutCopyKeepsNoRecordWithAnEmptyLayer(t *testing.T) {
	steps := copySteps(t)
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	for k := 0; k <= steps+1; k++ {
		e := newCopyEnv(t)
		e.registerAll(t)
		switch {
		case k == 0:
		case k <= steps:
			e.cutCopyAt(t, k)
		default:
			if _, err := copyLinks(e.blobs, e.snaps, e.layout, e.imgs, plenty); err != nil {
				t.Fatal(err)
			}
		}
		fs := newFakeImageStore()
		for _, img := range e.imgs {
			fs.images[img.RefName] = ctrdimages.Image{Name: img.RefName, Labels: labelled, Target: img.Blobs[0]}
		}

		if err := os.RemoveAll(e.layout); err != nil {
			t.Fatal(err)
		}
		if _, err := replaceDanglingPlacedLinks(e.snaps, e.layout); err != nil {
			t.Fatal(err)
		}
		_, err := removeStalePayloadRecords(context.Background(), fs, nil, func(d digest.Digest) bool {
			return blobKind(e.blobs, d.Encoded()) == "regular"
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, img := range e.imgs {
			if _, kept := fs.images[img.RefName]; !kept {
				continue
			}
			for _, l := range img.Blobs[2:] {
				got, err := os.ReadFile(e.layerFile(l))
				if err != nil || string(got) != string(e.data[l.Digest.Encoded()]) {
					t.Errorf("cut at %d: %s kept with layer %s = %q, %v", k, img.RefName, l.Digest, got, err)
				}
			}
		}
	}
}
