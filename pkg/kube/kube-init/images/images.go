// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package images makes the pre-packaged container images available to
// the k3s user-containerd that kubelet consumes, without a first-boot
// network pull and without copying gigabytes of layer blobs onto
// /persist while the node boots.
//
// The images ship as a plain OCI layout in the kube-images volume,
// which linuxkit unpacks into the rootfs at build time and overlay-mounts
// read-only at /images before any service starts. Nothing to mount here,
// and the blob paths live in the rootfs, so a symlink to one survives a
// reboot. At the IMPORTING phase, before k3s starts, kube-init:
//
//  1. after an upgrade from a release that unpacked images into
//     overlayfs, moves what that release left into EROFS (migrate.go),
//     on a committed partition only;
//  2. stages the blobs into containerd's content store by symlink, so
//     registration is metadata-only while the symlink is honoured (a
//     correct copy otherwise);
//  3. registers each image under the registry ref kubelet's pod specs
//     use and places its layers as erofs snapshots;
//  4. builds the external-boot-image on the device from the kernel and
//     initrd in the running rootfs, tagged with the running EVE release
//     and :latest (bootimage.go). It is not in the payload, so KubeVirt
//     boots the kernel this rootfs ships.
//
// The links last until the next planned reboot: before it, with k3s
// stopped, CopyPayloadLinks turns them into copies on /persist
// (copy.go), so a boot of another release still finds the images the
// cluster runs. Registration keeps a previous release's copies, and
// once the component pass has applied this build's components,
// RemoveSupersededImages deletes them (supersede.go).
package images

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"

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

	// containerdRoot is the user containerd's root: root in
	// pkg/kube/config-k3s.toml.
	containerdRoot = "/persist/vault/containerd"

	// contentStoreBlobs is the digest dir of the user-containerd
	// content store.
	contentStoreBlobs = containerdRoot + "/io.containerd.content.v1.content/blobs/sha256"

	// erofsSnapshotsDir holds the erofs snapshotter's snapshot
	// directories.
	erofsSnapshotsDir = containerdRoot + "/io.containerd.snapshotter.v1.erofs/snapshots"

	// catalogInLayout is the real-ref list shipped inside the layout.
	catalogInLayout = KubeImagesDir + "/upstream-images.list"
)

// servingTimeout bounds probeContainerd and DialContainerd. A variable so
// tests can shorten it.
var servingTimeout = 30 * time.Second

// probeContainerd returns an error unless the user containerd answers its
// health check within servingTimeout. The check waits for the connection
// to become ready, so against a dead or missing socket it would otherwise
// block for as long as ctx allows, and IMPORTING's has no deadline.
func probeContainerd(ctx context.Context, client *containerd.Client) error {
	ctx, cancel := context.WithTimeout(ctx, servingTimeout)
	defer cancel()
	serving, err := client.IsServing(ctx)
	if err == nil && !serving {
		err = errors.New("health check reports not serving")
	}
	if err != nil {
		return fmt.Errorf("containerd not reachable: %w", err)
	}
	return nil
}

// DialContainerd connects a kubectlx client to the user containerd at
// socket. Its health check is bounded like probeContainerd's: it waits
// for the connection to become ready, so against a dead or missing
// socket a caller whose ctx has no deadline would otherwise wait forever.
func DialContainerd(ctx context.Context, socket string) (*kubectlx.ContainerdClient, error) {
	ctx, cancel := context.WithTimeout(ctx, servingTimeout)
	defer cancel()
	return kubectlx.NewContainerd(ctx, socket)
}

// Prepare runs before k3s starts: it migrates the images a pre-EROFS
// release left in the overlayfs snapshotter, then registers the payload.
// Only setup failures are returned; per-image failures are logged and left
// to kubelet's network pull.
//
// The migration runs only once the running partition is committed.
// Until then EVE can fall back to the release the
// update replaced, which must find what it left as it left it: an
// overlayfs release its images (kube-init also holds k3s for those), an
// EVE-kvm one its records in eve-user-apps. Skipped, the migration runs on
// the next committed boot.
//
// Registration runs on every boot, not only after an upgrade: the
// external-boot-image is tagged with the running EVE release, and
// repeating it on an unchanged payload changes nothing. keepCopies is
// passed on to it (see ImportAll).
func Prepare(ctx context.Context, eveRelease string, installKubevirt, committed, keepCopies bool) error {
	return prepare(ctx, committed,
		func(ctx context.Context) error {
			_, err := MigrateFromOverlayfs(ctx, state.ContainerdSocket, KubeImagesDir, catalogInLayout)
			return err
		},
		func(ctx context.Context) error {
			return ImportAll(ctx, eveRelease, installKubevirt, keepCopies)
		})
}

// prepare is Prepare with the migration and the registration passed in.
func prepare(ctx context.Context, committed bool, migrate, register func(context.Context) error) error {
	if !committed {
		log.Printf("migration not run: the running partition is not committed " +
			"(or its state is not known yet); the next committed boot runs it")
	} else if err := migrate(ctx); err != nil {
		return fmt.Errorf("migrate from overlayfs: %w", err)
	}
	return register(ctx)
}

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
//
// keepCopies keeps the records of a previous release's images that were
// copied to /persist (see removeStalePayloadRecords). A node that never
// copies, of a K3S_BASE cluster, passes false.
func ImportAll(ctx context.Context, eveRelease string, installKubevirt, keepCopies bool) error {
	log.Printf("importing images (release=%s, kubevirt=%v)", eveRelease, installKubevirt)

	if err := registerLayout(ctx, state.ContainerdSocket, KubeImagesDir, catalogInLayout, keepCopies); err != nil {
		return fmt.Errorf("register kube-images: %w", err)
	}
	if installKubevirt {
		cc, err := DialContainerd(ctx, state.ContainerdSocket)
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
