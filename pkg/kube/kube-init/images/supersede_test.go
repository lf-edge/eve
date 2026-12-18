// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/containers"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/typeurl/v2"
	digest "github.com/opencontainers/go-digest"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestSuperseded(t *testing.T) {
	payload := map[string]struct{}{
		"docker.io/longhornio/longhorn-manager:v1.12.2": {},
		"quay.io/kubevirt/virt-api:v1.8.4":              {},
	}
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	cri := map[string]string{"io.cri-containerd.image": "managed"}
	app := map[string]string{eveDownloadedLabel: eveDownloadedValue}
	tests := []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		// A previous payload's record, copied or not.
		{"docker.io/longhornio/backing-image-manager:v1.9.1", labelled, true},
		{"docker.io/longhornio/longhorn-manager:v1.12.2", labelled, false},
		// A system image a 17.x release pulled.
		{"docker.io/longhornio/longhorn-manager:v1.9.1", cri, true},
		{"quay.io/kubevirt/virt-api@sha256:" + strings.Repeat("ab", 32), cri, true},
		{"quay.io/kubevirt/virt-api:v1.8.4", cri, false},
		// Another repository, a user's or EVE's.
		{"docker.io/library/nginx:1.27", cri, false},
		{"docker.io/longhornio/longhorn-ui:v1.9.1", cri, false},
		{"docker.io/0b6e5ad4-4f8a-4ff6-9df2-0a9e0e1c27d1-longhornio/longhorn-manager:v1.9.1", app, false},
		// CRI's image ID name has no repository.
		{"sha256:" + strings.Repeat("cd", 32), cri, false},
	}
	for _, tt := range tests {
		if got := superseded(tt.name, tt.labels, payload); got != tt.want {
			t.Errorf("superseded(%s, %v) = %v, want %v", tt.name, tt.labels, got, tt.want)
		}
	}
}

// A superseded image goes with the image ID record CRI keeps for it, or
// that record alone would keep its content; an image a user's name still
// uses keeps it. A user's image is never touched.
func TestRemoveSupersededDeletesImageIDRecords(t *testing.T) {
	fs := newFakeImageStore()
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	cri := map[string]string{"io.cri-containerd.image": "managed"}
	add := func(image string, labels map[string]string, names ...string) string {
		id := criImageID(image)
		fs.images[id.Name] = id
		for _, name := range names {
			fs.images[name] = ctrdimages.Image{Name: name, Labels: labels, Target: id.Target}
		}
		return id.Name
	}
	// The previous payload's copy of an image this one replaces, and its
	// replacement.
	lmOld := add("lm-old", labelled, "docker.io/longhornio/longhorn-manager:v1.9.1")
	lmNew := add("lm-new", labelled, "docker.io/longhornio/longhorn-manager:v1.12.2")
	// A version a 17.x release pulled, by tag and by digest.
	vaOld := add("va-old", cri, "quay.io/kubevirt/virt-api:v1.7.3",
		"quay.io/kubevirt/virt-api@"+digest.FromString("va-old").String())
	// A previous payload's image whose manifest a user's image shares.
	ui := add("ui", labelled, "docker.io/longhornio/longhorn-ui:v1.9.1")
	fs.images["docker.io/someone/ui:latest"] = ctrdimages.Image{Name: "docker.io/someone/ui:latest",
		Labels: cri, Target: criImageID("ui").Target}
	// A user's image.
	nginx := add("nginx", cri, "docker.io/library/nginx:1.27")
	payload := map[string]struct{}{
		"docker.io/longhornio/longhorn-manager:v1.12.2": {},
		"quay.io/kubevirt/virt-api:v1.8.4":              {},
	}

	res, err := removeSuperseded(context.Background(), fs, listedContainers{}, payload)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"docker.io/library/nginx:1.27", nginx,
		"docker.io/longhornio/longhorn-manager:v1.12.2", lmNew,
		"docker.io/someone/ui:latest", ui,
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(fs.images)); !slices.Equal(got, want) {
		t.Errorf("left %v, want %v (%s, %s gone)", got, want, lmOld, vaOld)
	}
	if res.Removed != 6 || res.InUse != nil {
		t.Errorf("result %+v, want 6 removed, none in use", res)
	}

	if res, err := removeSuperseded(context.Background(), fs, listedContainers{}, payload); err != nil || res.Removed != 0 {
		t.Errorf("second run removed %d, err %v; want 0, nil", res.Removed, err)
	}
}

// listedContainers is a containers.Store whose List returns ctrs.
type listedContainers struct {
	containers.Store // nil: removeSuperseded only lists
	ctrs             []containers.Container
}

func (s listedContainers) List(context.Context, ...string) ([]containers.Container, error) {
	return s.ctrs, nil
}

// criContainer is a container as CRI creates it: no Image, the image ID
// in its metadata (version is "v1").
func criContainer(id, version, imageID string) containers.Container {
	meta := fmt.Sprintf(`{"Version":%q,"Metadata":{"ID":%q,"Name":"c","ImageRef":%q}}`, version, id, imageID)
	return containers.Container{ID: id, Extensions: map[string]typeurl.Any{
		criContainerMetadata: &anypb.Any{TypeUrl: "github.com/containerd/containerd/v2/internal/cri/store/container/Metadata",
			Value: []byte(meta)},
	}}
}

// A superseded image a container uses, by name or by image ID, keeps its
// records, as kubelet's image GC keeps it; an unused one goes.
func TestRemoveSupersededKeepsImagesContainersUse(t *testing.T) {
	fs := newFakeImageStore()
	labelled := map[string]string{payloadLabel: payloadLabelValue}
	cri := map[string]string{"io.cri-containerd.image": "managed"}
	add := func(image string, labels map[string]string, names ...string) string {
		id := criImageID(image)
		fs.images[id.Name] = id
		for _, name := range names {
			fs.images[name] = ctrdimages.Image{Name: name, Labels: labels, Target: id.Target}
		}
		return id.Name
	}
	lmOld := add("lm-old", labelled, "docker.io/longhornio/longhorn-manager:v1.9.1")
	vaDigest := "quay.io/kubevirt/virt-api@" + digest.FromString("va-old").String()
	vaOld := add("va-old", cri, "quay.io/kubevirt/virt-api:v1.7.3", vaDigest)
	bmOld := add("bm-old", labelled, "docker.io/longhornio/backing-image-manager:v1.9.1")
	payload := map[string]struct{}{
		"docker.io/longhornio/longhorn-manager:v1.12.2": {},
		"quay.io/kubevirt/virt-api:v1.8.4":              {},
	}
	ctrs := listedContainers{ctrs: []containers.Container{
		{ID: "by-name", Image: "docker.io/longhornio/longhorn-manager:v1.9.1"},
		criContainer("by-id", "v1", vaOld),
	}}

	res, err := removeSuperseded(context.Background(), fs, ctrs, payload)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"docker.io/longhornio/longhorn-manager:v1.9.1", lmOld,
		"quay.io/kubevirt/virt-api:v1.7.3", vaDigest, vaOld,
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(fs.images)); !slices.Equal(got, want) {
		t.Errorf("left %v, want %v (%s gone)", got, want, bmOld)
	}
	inUse := []string{"docker.io/longhornio/longhorn-manager:v1.9.1", "quay.io/kubevirt/virt-api:v1.7.3", vaDigest}
	slices.Sort(inUse)
	if slices.Sort(res.InUse); res.Removed != 2 || !slices.Equal(res.InUse, inUse) {
		t.Errorf("result %+v, want 2 removed, %v in use", res, inUse)
	}
}

// Metadata of a version this code does not know may name the image
// elsewhere: nothing is removed.
func TestRemoveSupersededRefusesUnknownCRIMetadata(t *testing.T) {
	fs := newFakeImageStore()
	fs.images["docker.io/longhornio/longhorn-manager:v1.9.1"] = ctrdimages.Image{
		Name:   "docker.io/longhornio/longhorn-manager:v1.9.1",
		Labels: map[string]string{payloadLabel: payloadLabelValue},
		Target: criImageID("lm-old").Target,
	}
	ctrs := listedContainers{ctrs: []containers.Container{criContainer("c", "v2", "sha256:x")}}
	payload := map[string]struct{}{"docker.io/longhornio/longhorn-manager:v1.12.2": {}}

	res, err := removeSuperseded(context.Background(), fs, ctrs, payload)
	if err == nil || !strings.Contains(err.Error(), `CRI metadata version "v2" unknown`) {
		t.Errorf("err = %v, want the unknown version", err)
	}
	if res.Removed != 0 || len(fs.images) != 1 {
		t.Errorf("removed %d, %d records left; want 0, 1", res.Removed, len(fs.images))
	}
}

func TestRemoveSupersededImagesUnreachableContainerd(t *testing.T) {
	for kind, socket := range unreachableSockets(t) {
		t.Run(kind, func(t *testing.T) {
			err := returnsWithin(t, 10*time.Second, func() error {
				_, err := RemoveSupersededImages(context.Background(), socket)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "containerd not reachable") {
				t.Errorf("err = %v, want containerd not reachable", err)
			}
		})
	}
}
