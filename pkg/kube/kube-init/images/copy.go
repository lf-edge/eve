// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	digest "github.com/opencontainers/go-digest"
)

// copyFloor is what the copy leaves free on /persist, a filesystem of
// fsSize bytes: 512 MiB above the 5% kubelet's eviction manager keeps
// free (k3s's default eviction-hard is imagefs.available<5% and
// nodefs.available<5%), so the reboot does not bring pod evictions.
func copyFloor(fsSize uint64) uint64 {
	return 512<<20 + fsSize/20
}

// ErrNotEnoughSpace is returned, with the numbers, when the copy would
// leave /persist with less than copyFloor free.
var ErrNotEnoughSpace = errors.New("not enough space on /persist for the copy")

// CopyResult counts what CopyPayloadLinks replaced. Bytes is what was
// written; hard links add none.
type CopyResult struct {
	Blobs, Layers int
	Bytes         int64
}

// replaceFile is replaceAtomically; tests replace it to record or cut the
// copy's steps.
var replaceFile = replaceAtomically

// CopyPayloadLinks turns every content-store blob and snapshot layer.erofs
// that still links into the payload at layoutDir into a file on /persist,
// so they survive a boot of another release. k3s must be stopped.
func CopyPayloadLinks(layoutDir string) (CopyResult, error) {
	imgs, err := parseLayout(layoutDir)
	if err != nil {
		return CopyResult{}, err
	}
	return copyLinks(contentStoreBlobs, erofsSnapshotsDir, layoutDir, imgs, fsSpace)
}

// payloadLink is a symlink into the layout that still resolves.
type payloadLink struct {
	path, src string
	size      int64
}

// payloadLinkAt returns the link at path if it points into layoutDir's
// blobs and its target exists. Registration writes absolute targets.
func payloadLinkAt(path, layoutDir string) (payloadLink, bool, error) {
	target, err := os.Readlink(path)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENOTDIR):
		return payloadLink{}, false, nil // absent, not a link, or not a snapshot dir
	case err != nil:
		return payloadLink{}, false, fmt.Errorf("read link %s: %w", path, err)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	if !strings.HasPrefix(filepath.Clean(target), filepath.Join(layoutDir, "blobs")+string(filepath.Separator)) {
		return payloadLink{}, false, nil
	}
	st, err := os.Stat(target)
	if errors.Is(err, os.ErrNotExist) {
		return payloadLink{}, false, nil
	}
	if err != nil {
		return payloadLink{}, false, err
	}
	return payloadLink{path: path, src: target, size: st.Size()}, true, nil
}

// copyLinks copies in three steps: the content-store blobs but the
// manifests, then the snapshots' layers (a hard link to the content blob
// when that is a file, otherwise a copy), then the manifests. A manifest
// is copied only if its config and layers are files in the content store
// by then; every snapshot layer is, or the copy stopped before. So a
// manifest that is a file means its whole image is, however the copy was
// cut short: registration keeps the record of such an image only.
func copyLinks(blobsDir, snapshotsDir, layoutDir string, imgs []layoutImage,
	space func(string) (avail, size uint64, err error)) (CopyResult, error) {
	layoutDir = filepath.Clean(layoutDir)

	if err := removeCopyLeftovers(blobsDir, snapshotsDir); err != nil {
		return CopyResult{}, err
	}

	copying := make(map[string]bool) // hex of the blobs being copied
	isFile := func(hex string) bool {
		return copying[hex] || blobKind(blobsDir, hex) == "regular"
	}
	add := func(to *[]payloadLink, d digest.Digest) error {
		hex := d.Encoded()
		if copying[hex] {
			return nil
		}
		l, ok, err := payloadLinkAt(filepath.Join(blobsDir, hex), layoutDir)
		if ok {
			copying[hex] = true
			*to = append(*to, l)
		}
		return err
	}
	var blobs, manifests []payloadLink
	for _, img := range imgs {
		for _, b := range img.Blobs[1:] {
			if err := add(&blobs, b.Digest); err != nil {
				return CopyResult{}, err
			}
		}
	}
	for _, img := range imgs {
		complete := true
		for _, b := range img.Blobs[1:] {
			complete = complete && isFile(b.Digest.Encoded())
		}
		if !complete {
			continue
		}
		if err := add(&manifests, img.Blobs[0].Digest); err != nil {
			return CopyResult{}, err
		}
	}

	var layers []payloadLink
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return CopyResult{}, err
	}
	for _, e := range entries {
		l, ok, err := payloadLinkAt(filepath.Join(snapshotsDir, e.Name(), erofsLayerFile), layoutDir)
		if err != nil {
			return CopyResult{}, err
		}
		if ok {
			layers = append(layers, l)
		}
	}

	// Only a layer with no content blob file to link to needs a second
	// copy, once per blob.
	need := int64(0)
	for _, b := range append(blobs, manifests...) {
		need += b.size
	}
	alone := make(map[string]bool)
	for _, l := range layers {
		hex := filepath.Base(l.src)
		if isFile(hex) || alone[hex] {
			continue
		}
		alone[hex] = true
		need += l.size
	}
	if need > 0 {
		avail, size, err := space(blobsDir)
		if err != nil {
			return CopyResult{}, err
		}
		if floor := copyFloor(size); avail < uint64(need)+floor {
			return CopyResult{}, fmt.Errorf("%w: need %d bytes, %d free, %d to stay free",
				ErrNotEnoughSpace, need, avail, floor)
		}
	}

	var res CopyResult
	copyBlobs := func(bs []payloadLink) error {
		for _, b := range bs {
			if err := replaceFile(b.path, copyOf(b.src)); err != nil {
				return err
			}
			res.Blobs++
			res.Bytes += b.size
		}
		return nil
	}
	if err := copyBlobs(blobs); err != nil {
		return res, err
	}
	copied := make(map[string]string) // hex -> the layer file written for it
	for _, l := range layers {
		hex := filepath.Base(l.src)
		from := filepath.Join(blobsDir, hex)
		if blobKind(blobsDir, hex) != "regular" {
			from = copied[hex]
		}
		if from != "" {
			if err := replaceFile(l.path, func(tmp string) error { return os.Link(from, tmp) }); err != nil {
				return res, err
			}
		} else {
			if err := replaceFile(l.path, copyOf(l.src)); err != nil {
				return res, err
			}
			res.Bytes += l.size
			copied[hex] = l.path
		}
		res.Layers++
	}
	return res, copyBlobs(manifests)
}

// removeCopyLeftovers deletes the temporary files of replaceAtomically an
// interrupted run left: those of a content-store blob in blobsDir and of
// a layer.erofs in each snapshot directory. Nothing else removes them.
func removeCopyLeftovers(blobsDir, snapshotsDir string) error {
	var errs []error
	sweep := func(dir string, match func(name string) bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				errs = append(errs, err)
			}
			return
		}
		for _, e := range entries {
			name, ok := tempFor(e.Name())
			if ok && e.Type().IsRegular() && match(name) {
				if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, err)
				}
			}
		}
	}
	sweep(blobsDir, func(name string) bool {
		return digest.NewDigestFromEncoded(digest.SHA256, name).Validate() == nil
	})
	snaps, err := os.ReadDir(snapshotsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, s := range snaps {
		sweep(filepath.Join(snapshotsDir, s.Name()), func(name string) bool {
			return name == erofsLayerFile
		})
	}
	return errors.Join(errs...)
}

// copyOf returns a write for replaceAtomically that copies src.
func copyOf(src string) func(tmp string) error {
	return func(tmp string) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	}
}
