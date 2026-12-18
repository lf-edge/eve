// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/reference"
	digest "github.com/opencontainers/go-digest"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

// SupersedeResult says what RemoveSupersededImages did.
type SupersedeResult struct {
	// Removed counts the records deleted, image ID records included.
	Removed int
	// InUse names the superseded records kept because a container uses
	// their image.
	InUse []string
}

// RemoveSupersededImages deletes the records of the system images the
// running payload superseded, but those of an image a container uses,
// then runs a GC pass, which frees their copies on /persist. Call it only
// once the component pass has applied this build's components: until
// then the cluster may still run them.
func RemoveSupersededImages(ctx context.Context, socket string) (SupersedeResult, error) {
	client, err := containerd.New(socket)
	if err != nil {
		return SupersedeResult{}, fmt.Errorf("containerd client: %w", err)
	}
	defer func() { _ = client.Close() }()
	ctx = namespaces.WithNamespace(ctx, kubectlx.K8sContainerdNamespace)
	if err := probeContainerd(ctx, client); err != nil {
		return SupersedeResult{}, err
	}
	_, names, err := payloadIdentity(KubeImagesDir, catalogInLayout)
	if err != nil {
		return SupersedeResult{}, err
	}
	res, err := removeSuperseded(ctx, client.ImageService(), client.ContainerService(), names)
	if gcErr := collectGarbage(ctx, client.LeasesService()); gcErr != nil {
		err = errors.Join(err, fmt.Errorf("collect garbage: %w", gcErr))
	}
	return res, err
}

// removeSuperseded deletes every record superseded reports, with the
// image ID records CRI keeps for them (see removeImages), but those of an
// image a container uses.
func removeSuperseded(ctx context.Context, is ctrdimages.Store, cs containers.Store,
	payloadNames map[string]struct{}) (SupersedeResult, error) {
	imgs, err := is.List(ctx)
	if err != nil {
		return SupersedeResult{}, fmt.Errorf("list images: %w", err)
	}
	used, err := imagesInUse(ctx, cs, imgs)
	if err != nil {
		return SupersedeResult{}, err
	}
	var res SupersedeResult
	names := make(map[string]struct{})
	for _, img := range imgs {
		if !superseded(img.Name, img.Labels, payloadNames) {
			continue
		}
		if _, ok := used[img.Target.Digest]; ok {
			res.InUse = append(res.InUse, img.Name)
			continue
		}
		names[img.Name] = struct{}{}
	}
	res.Removed, err = removeImages(ctx, is, names)
	return res, err
}

// criContainerMetadata is the container extension in which CRI records
// the metadata of a container it creates (containerd
// internal/cri/labels/labels.go).
const criContainerMetadata = "io.cri-containerd.container.metadata"

// imagesInUse returns the targets of the images containers use, as
// kubelet's image GC counts them, by the names in the image records: a
// container's Image names its image, and CRI, which sets no Image, records
// the image ID (sha256:<config digest>, the name of CRI's ID record) as
// ImageRef in its metadata, version v1 (containerd
// internal/cri/store/container/metadata.go).
func imagesInUse(ctx context.Context, cs containers.Store, imgs []ctrdimages.Image) (map[digest.Digest]struct{}, error) {
	ctrs, err := cs.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	refs := make(map[string]struct{})
	for _, c := range ctrs {
		refs[c.Image] = struct{}{}
		ext, ok := c.Extensions[criContainerMetadata]
		if !ok {
			continue
		}
		var meta struct {
			Version  string
			Metadata struct{ ImageRef string }
		}
		if err := json.Unmarshal(ext.GetValue(), &meta); err != nil {
			return nil, fmt.Errorf("container %s: read CRI metadata: %w", c.ID, err)
		}
		if meta.Version != "v1" {
			return nil, fmt.Errorf("container %s: CRI metadata version %q unknown", c.ID, meta.Version)
		}
		refs[meta.Metadata.ImageRef] = struct{}{}
	}
	used := make(map[digest.Digest]struct{})
	for _, img := range imgs {
		if _, ok := refs[img.Name]; ok {
			used[img.Target.Digest] = struct{}{}
		}
	}
	return used, nil
}

// superseded reports whether the record name, with labels, is a system
// image the payload with payloadNames replaced: a name the payload does
// not register that either a previous payload registered, copied or not,
// or that is in the repository of a payload name (a version a 17.x release
// pulled, converted by the migration). Any other record, an EVE app image
// or a user's, is never superseded.
func superseded(name string, labels map[string]string, payloadNames map[string]struct{}) bool {
	if _, ok := payloadNames[name]; ok {
		return false
	}
	if labels[payloadLabel] == payloadLabelValue {
		return true
	}
	repo := repository(name)
	if repo == "" {
		return false
	}
	for p := range payloadNames {
		if repository(p) == repo {
			return true
		}
	}
	return false
}

// repository returns name without its tag and digest, or "" when name is
// not an image reference (an image ID).
func repository(name string) string {
	spec, err := reference.Parse(name)
	if err != nil {
		return ""
	}
	return spec.Locator
}
