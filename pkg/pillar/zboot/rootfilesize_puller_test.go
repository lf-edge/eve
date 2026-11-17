// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zboot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/lf-edge/edge-containers/pkg/registry"
	"github.com/lf-edge/eve/pkg/pillar/cas"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// The size check is only worth something if it measures the file that the
// puller writes: both have to match the label against the tar entry names in
// the same way.
func TestRootFileSizeAgreesWithPuller(t *testing.T) {
	const size = 3000
	for _, label := range []string{"/bits/rootfs.img", "bits/rootfs.img", "./bits/rootfs.img"} {
		for _, entry := range []string{"bits/rootfs.img", "/bits/rootfs.img", "./bits/rootfs.img", "bits//rootfs.img"} {
			t.Run(fmt.Sprintf("label %s, entry %s", label, entry), func(t *testing.T) {
				layer := makeTar(t, false, tarFile{"bits/rootfs-ext.img", 7000}, tarFile{entry, size})

				var written bytes.Buffer
				target := &registry.FilesTarget{Root: &written, AcceptHash: true}
				config, err := json.Marshal(ocispec.Image{Config: ocispec.ImageConfig{
					Labels: map[string]string{registry.AnnotationRootPath: label}}})
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				if err := target.Push(ctx, ocispec.Descriptor{MediaType: registry.MimeTypeOCIImageConfig},
					bytes.NewReader(config)); err != nil {
					t.Fatal(err)
				}
				if err := target.Push(ctx, ocispec.Descriptor{MediaType: mtTar}, bytes.NewReader(layer)); err != nil {
					t.Fatal(err)
				}

				c := &blobCAS{
					layers: []cas.ImageLayer{{Digest: "a", MediaType: mtTar}},
					blobs:  map[string][]byte{"a": layer},
				}
				got, found, err := rootFileSize(ctx, c, "ref", label)
				if err != nil {
					t.Fatal(err)
				}
				if !found {
					got = 0
				}
				if got != int64(written.Len()) {
					t.Errorf("size check sees %d bytes (found %t), the puller writes %d", got, found, written.Len())
				}
			})
		}
	}
}
