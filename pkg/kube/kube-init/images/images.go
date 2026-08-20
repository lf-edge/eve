// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package images makes the pre-packaged container images available to
// the k3s user-containerd that kubelet consumes, without a first-boot
// network pull and without copying gigabytes of layer blobs onto
// /persist.
//
// The images ship as a plain OCI layout in the eve-kube-images volume,
// which linuxkit unpacks into the rootfs at build time and overlay-mounts
// read-only at /images before any service starts. Nothing to mount here,
// and the blob paths live in the rootfs, so a symlink to one survives a
// reboot. At the IMPORTING phase kube-init:
//
//  1. stages the blobs into containerd's content store by symlink, so
//     registration is metadata-only while the symlink is honoured (a
//     correct copy otherwise);
//  2. registers each image under the registry ref kubelet's pod specs
//     use and places its layers as erofs snapshots;
//  3. builds the external-boot-image on the device from the kernel and
//     initrd in the running rootfs, tagged with the running EVE release
//     and :latest (bootimage.go). It is not in the payload, so KubeVirt
//     boots the kernel this rootfs ships.
package images

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
)

const (
	// KubeImagesDir is the OCI image layout of every pre-packaged
	// image, bound in by the linuxkit rootfs (kube-images:/images:ro).
	KubeImagesDir = "/images"

	// ExternalBootImageName is the fully-qualified image name
	// kubelet pod specs reference, tagged with the running EVE
	// release and :latest.
	ExternalBootImageName = "docker.io/lfedge/eve-external-boot-image"

	// contentStoreBlobs is the digest dir of the user-containerd
	// content store (root from pkg/kube/config-k3s.toml).
	contentStoreBlobs = "/persist/vault/containerd/io.containerd.content.v1.content/blobs/sha256"

	// erofsSnapshotsDir holds the erofs snapshotter's snapshot
	// directories (root from pkg/kube/config-k3s.toml).
	erofsSnapshotsDir = "/persist/vault/containerd/io.containerd.snapshotter.v1.erofs/snapshots"

	// catalogInLayout is the real-ref list shipped inside the layout.
	catalogInLayout = KubeImagesDir + "/upstream-images.list"
)

// ImportAll makes the pre-packaged images available to the k3s user
// containerd with no blob copy to /persist, then, when KubeVirt is
// enabled, builds the external-boot-image for the running release.
//
// Per-image failures stay best-effort inside registerLayout, which leaves
// kubelet's network pull as the fallback for that image, and a failed
// external-boot-image build is retried by the monitor's re-import. A setup
// failure (no layout, containerd unreachable) is returned: the caller's
// state machine retries IMPORTING and records the error for the status
// socket, and reporting RUNNING with no images registered is worse than
// retrying.
func ImportAll(ctx context.Context, eveRelease string, installKubevirt bool) error {
	log.Printf("importing images (release=%s, kubevirt=%v)", eveRelease, installKubevirt)

	if err := registerLayout(ctx, state.ContainerdSocket, KubeImagesDir, catalogInLayout); err != nil {
		return fmt.Errorf("register kube-images: %w", err)
	}
	if installKubevirt {
		cc, err := kubectlx.NewContainerd(ctx, state.ContainerdSocket)
		if err != nil {
			log.Printf("WARNING: containerd client: %v (skipping the external-boot-image)", err)
		} else {
			if err := EnsureExternalBootImage(ctx, cc, eveRelease); err != nil {
				log.Printf("WARNING: external-boot-image build failed: %v", err)
			}
			cleanupOldImages(ctx, cc, ExternalBootImageName, eveRelease)
			_ = cc.Close()
		}
	}
	log.Printf("image import phase complete")
	return nil
}

// linkBlob symlinks a single content-store blob at dst to src in the
// read-only payload, unless dst already exists. Symlink because src is on
// another filesystem (hardlink impossible) and a copy is exactly what we
// avoid. content.Store.Info os.Stats the path
// (following the link), which enables the shared-mode zero-copy
// short-circuit. Returns true if a new link was created.
//
// Staged per-blob immediately before WriteBlob: a symlink no registered
// image references yet is unreferenced content that containerd's GC
// reaps, so a bulk pre-stage would lose whatever registration has not
// reached.
func linkBlob(src, dst string) (linked bool, err error) {
	if _, statErr := os.Lstat(dst); statErr == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return false, fmt.Errorf("mkdir %s: %w", filepath.Dir(dst), err)
	}
	if err := os.Symlink(src, dst); err != nil {
		return false, fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
	}
	return true, nil
}

// EnsureExternalBootImage makes ExternalBootImageName:<eveRelease>
// and :latest name an image built from bootFiles. It builds only
// when the :<eveRelease> tag is absent, so the image is built once
// per EVE release; distinct builds have distinct release strings.
// :latest is checked on every call, so a failed re-tag is retried.
// A missing input is an error, which the monitor's next reimport
// retries: pillar's rootfs, which holds the initrd, may not be
// mounted yet when kube-init first runs.
func EnsureExternalBootImage(ctx context.Context, cc *kubectlx.ContainerdClient,
	eveRelease string,
) error {
	fullImageName := ExternalBootImageName + ":" + eveRelease
	digest, err := cc.ImageDigest(ctx, fullImageName)
	if err != nil {
		return fmt.Errorf("check %s: %w", fullImageName, err)
	}
	if digest == "" {
		if err := buildExternalBootImage(ctx, cc, fullImageName); err != nil {
			return err
		}
	}
	// The image store on /persist survives upgrades, so :latest may
	// still point at the previous release; TagImage overwrites it.
	latestRef := ExternalBootImageName + ":latest"
	latest, err := cc.ImageDigest(ctx, latestRef)
	if err != nil {
		return fmt.Errorf("check %s: %w", latestRef, err)
	}
	if digest != "" && latest == digest {
		return nil
	}
	if err := cc.TagImage(ctx, fullImageName, latestRef); err != nil {
		return fmt.Errorf("re-tag %s -> %s: %w", fullImageName, latestRef, err)
	}
	return nil
}

// buildExternalBootImage streams the archive of bootFiles into
// containerd, tagged fullImageName and pinned like the payload's
// images: pillar starts it with imagePullPolicy Never, so kubelet's
// image GC must not delete it. TagImage carries the pin to :latest.
func buildExternalBootImage(ctx context.Context, cc *kubectlx.ContainerdClient,
	fullImageName string,
) error {
	for _, f := range bootFiles {
		if _, err := os.Stat(f.src); err != nil {
			return fmt.Errorf("external-boot-image input: %w", err)
		}
	}

	pr, pw := io.Pipe()
	go func() {
		_, err := writeBootImageArchive(pw, bootFiles, fullImageName)
		pw.CloseWithError(err)
	}()
	_, err := cc.ImportImageFrom(ctx, pr, withPin())
	pr.CloseWithError(err)
	if err != nil {
		return fmt.Errorf("import external-boot-image: %w", err)
	}
	log.Printf("built external-boot-image %s", fullImageName)
	return nil
}

// cleanupOldImages lists every image whose name starts with baseName
// in containerd's k8s.io namespace and removes the entries that
// don't match the current tag. Prevents stale EVE-authored images
// from accumulating across upgrades. Best-effort: per-remove
// failures are warnings.
func cleanupOldImages(ctx context.Context, cc *kubectlx.ContainerdClient,
	baseName, currentTag string,
) {
	log.Printf("cleaning up old images for %s, keeping tag: %s", baseName, currentTag)
	refs, err := cc.ListImages(ctx)
	if err != nil {
		log.Printf("WARNING: failed to list images for cleanup: %v", err)
		return
	}
	currentImage := baseName + ":" + currentTag
	latestImage := baseName + ":latest"
	prefix := baseName + ":"
	for _, ref := range refs {
		if ref == "" || !strings.HasPrefix(ref, prefix) ||
			ref == currentImage || ref == latestImage {
			continue
		}
		log.Printf("removing old image: %s", ref)
		if err := cc.DeleteImage(ctx, ref); err != nil {
			log.Printf("WARNING: failed to remove old image %s: %v", ref, err)
		}
	}
	log.Printf("old image cleanup completed for %s", baseName)
}
