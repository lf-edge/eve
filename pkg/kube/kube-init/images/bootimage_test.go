// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

func testBootFiles(t *testing.T) []bootFile {
	t.Helper()
	dir := t.TempDir()
	files := []bootFile{
		{name: "kernel", src: filepath.Join(dir, "kernel")},
		{name: "runx-initrd", src: filepath.Join(dir, "runx-initrd")},
	}
	for i, f := range files {
		if err := os.WriteFile(f.src, bytes.Repeat([]byte{byte('a' + i)}, 1000+i), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func readTar(t *testing.T, data []byte) (map[string][]byte, map[string]*tar.Header) {
	t.Helper()
	contents := map[string][]byte{}
	headers := map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		contents[hdr.Name] = b
		headers[hdr.Name] = hdr
	}
	return contents, headers
}

func TestBootImageArchiveIsReproducible(t *testing.T) {
	files := testBootFiles(t)
	const tag = ExternalBootImageName + ":1.2.3-k-amd64"
	var a, b bytes.Buffer
	idA, err := writeBootImageArchive(&a, files, tag)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.Chtimes(f.src, time.Now(), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	idB, err := writeBootImageArchive(&b, files, tag)
	if err != nil {
		t.Fatal(err)
	}
	if idA != idB || !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatalf("archives differ for the same inputs: %s vs %s", idA, idB)
	}

	if err := os.WriteFile(files[0].src, []byte("other kernel"), 0o600); err != nil {
		t.Fatal(err)
	}
	idC, err := writeBootImageArchive(io.Discard, files, tag)
	if err != nil {
		t.Fatal(err)
	}
	if idC == idA {
		t.Fatalf("diff ID did not change with the kernel")
	}
}

func TestBootImageArchiveLayout(t *testing.T) {
	files := testBootFiles(t)
	const tag = ExternalBootImageName + ":1.2.3-k-amd64"
	var buf bytes.Buffer
	diffID, err := writeBootImageArchive(&buf, files, tag)
	if err != nil {
		t.Fatal(err)
	}
	outer, _ := readTar(t, buf.Bytes())

	var manifest []archiveManifest
	if err := json.Unmarshal(outer["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest) != 1 || len(manifest[0].RepoTags) != 1 || manifest[0].RepoTags[0] != tag {
		t.Fatalf("manifest = %+v, want one image tagged %s", manifest, tag)
	}
	m := manifest[0]

	configSum := sha256.Sum256(outer[m.Config])
	if m.Config != hex.EncodeToString(configSum[:])+".json" {
		t.Errorf("config %s is not named by its digest", m.Config)
	}
	var config imageConfig
	if err := json.Unmarshal(outer[m.Config], &config); err != nil {
		t.Fatal(err)
	}
	if config.Architecture != runtime.GOARCH || config.OS != "linux" {
		t.Errorf("config platform = %s/%s", config.OS, config.Architecture)
	}

	if len(m.Layers) != 1 {
		t.Fatalf("layers = %v, want one", m.Layers)
	}
	layer := outer[m.Layers[0]]
	layerSum := sha256.Sum256(layer)
	if got := "sha256:" + hex.EncodeToString(layerSum[:]); got != diffID ||
		len(config.RootFS.DiffIDs) != 1 || config.RootFS.DiffIDs[0] != diffID {
		t.Errorf("layer digest %s, returned diff ID %s, config diff IDs %v",
			got, diffID, config.RootFS.DiffIDs)
	}

	inner, headers := readTar(t, layer)
	if len(inner) != len(files) {
		t.Errorf("layer has %d files, want %d", len(inner), len(files))
	}
	for _, f := range files {
		want, err := os.ReadFile(f.src)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(inner[f.name], want) {
			t.Errorf("%s content differs from %s", f.name, f.src)
		}
		hdr := headers[f.name]
		if hdr.Mode != 0o666 || hdr.Uid != 0 || hdr.Gid != 0 || !hdr.ModTime.Equal(time.Unix(0, 0)) {
			t.Errorf("%s header mode %o uid %d gid %d mtime %v",
				f.name, hdr.Mode, hdr.Uid, hdr.Gid, hdr.ModTime)
		}
	}
}

// The external-boot-image is pinned like the payload's images: pillar
// starts it with imagePullPolicy Never. Built through containerd's own
// importer, both its tags carry the pin, :latest through TagImage, also
// when :latest still names another release's unpinned build.
func TestExternalBootImageIsPinned(t *testing.T) {
	prev := bootFiles
	bootFiles = testBootFiles(t)
	t.Cleanup(func() { bootFiles = prev })

	is := newFakeImageStore()
	const latest = ExternalBootImageName + ":latest"
	is.images[latest] = ctrdimages.Image{Name: latest,
		Target: ocispec.Descriptor{Digest: digest.FromString("previous release")}}
	client, err := containerd.New("", containerd.WithServices(
		containerd.WithContentStore(&memContentStore{fakeContentStore: &fakeContentStore{}}),
		containerd.WithImageStore(is)))
	if err != nil {
		t.Fatal(err)
	}
	cc := kubectlx.NewContainerdFromClient(client)
	t.Cleanup(func() { _ = cc.Close() })
	// With a lease in ctx the import needs no leases service.
	ctx := leases.WithLease(context.Background(), "test")

	const release = ExternalBootImageName + ":1.2.3-k-amd64"
	if err := EnsureExternalBootImage(ctx, cc, "1.2.3-k-amd64"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{release, latest} {
		img, ok := is.images[name]
		if !ok {
			t.Fatalf("no record %s", name)
		}
		if img.Labels[criPinnedLabel] != criPinnedLabelValue {
			t.Errorf("%s labels %v, want %s=%s", name, img.Labels, criPinnedLabel, criPinnedLabelValue)
		}
	}
	if got, want := is.images[latest].Target.Digest, is.images[release].Target.Digest; got != want {
		t.Errorf(":latest names %s, want the build %s", got, want)
	}
}

// memContentStore is an in-memory content store, complete enough for
// containerd's importer; labels are kept by the embedded fakeContentStore.
type memContentStore struct {
	*fakeContentStore
	blobs map[digest.Digest][]byte
}

func (s *memContentStore) Info(_ context.Context, d digest.Digest) (content.Info, error) {
	b, ok := s.blobs[d]
	if !ok {
		return content.Info{}, fmt.Errorf("blob %s: %w", d, errdefs.ErrNotFound)
	}
	return content.Info{Digest: d, Size: int64(len(b)), Labels: s.labels[d]}, nil
}

func (s *memContentStore) Walk(ctx context.Context, fn content.WalkFunc, _ ...string) error {
	for d := range s.blobs {
		info, err := s.Info(ctx, d)
		if err != nil {
			return err
		}
		if err := fn(info); err != nil {
			return err
		}
	}
	return nil
}

func (s *memContentStore) Delete(_ context.Context, d digest.Digest) error {
	delete(s.blobs, d)
	return nil
}

func (s *memContentStore) ReaderAt(_ context.Context, desc ocispec.Descriptor) (content.ReaderAt, error) {
	b, ok := s.blobs[desc.Digest]
	if !ok {
		return nil, fmt.Errorf("blob %s: %w", desc.Digest, errdefs.ErrNotFound)
	}
	return memReaderAt{bytes.NewReader(b)}, nil
}

func (s *memContentStore) Status(context.Context, string) (content.Status, error) {
	return content.Status{}, errdefs.ErrNotFound
}

func (s *memContentStore) ListStatuses(context.Context, ...string) ([]content.Status, error) {
	return nil, nil
}

func (s *memContentStore) Abort(context.Context, string) error { return nil }

func (s *memContentStore) Writer(_ context.Context, opts ...content.WriterOpt) (content.Writer, error) {
	var wo content.WriterOpts
	for _, o := range opts {
		if err := o(&wo); err != nil {
			return nil, err
		}
	}
	return &memWriter{store: s, ref: wo.Ref}, nil
}

type memReaderAt struct{ *bytes.Reader }

func (memReaderAt) Close() error { return nil }

type memWriter struct {
	bytes.Buffer
	store *memContentStore
	ref   string
}

func (w *memWriter) Close() error           { return nil }
func (w *memWriter) Digest() digest.Digest  { return digest.FromBytes(w.Bytes()) }
func (w *memWriter) Truncate(n int64) error { w.Buffer.Truncate(int(n)); return nil }

func (w *memWriter) Status() (content.Status, error) {
	return content.Status{Ref: w.ref, Offset: int64(w.Len())}, nil
}

func (w *memWriter) Commit(_ context.Context, size int64, expected digest.Digest, opts ...content.Opt) error {
	d := w.Digest()
	if size > 0 && size != int64(w.Len()) {
		return fmt.Errorf("%s: size %d, want %d", w.ref, w.Len(), size)
	}
	if expected != "" && expected != d {
		return fmt.Errorf("%s: digest %s, want %s", w.ref, d, expected)
	}
	var info content.Info
	for _, o := range opts {
		if err := o(&info); err != nil {
			return err
		}
	}
	if w.store.blobs == nil {
		w.store.blobs = map[digest.Digest][]byte{}
	}
	w.store.blobs[d] = bytes.Clone(w.Bytes())
	if info.Labels != nil {
		if _, err := w.store.Update(context.Background(), content.Info{Digest: d, Labels: info.Labels}); err != nil {
			return err
		}
	}
	return nil
}
