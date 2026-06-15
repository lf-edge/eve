// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cas

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestPlatformManifest(t *testing.T) {
	desc := func(fill, os, arch string) v1.Descriptor {
		d := v1.Descriptor{Digest: v1.Hash{Algorithm: "sha256", Hex: strings.Repeat(fill, 64)}}
		if os != "" {
			d.Platform = &v1.Platform{OS: os, Architecture: arch}
		}
		return d
	}
	other := desc("a", runtime.GOOS, "not-"+runtime.GOARCH)
	noPlatform := desc("b", "", "")
	ours := desc("c", runtime.GOOS, runtime.GOARCH)

	got, err := platformManifest([]v1.Descriptor{other, noPlatform, ours})
	if err != nil || got != ours.Digest.String() {
		t.Errorf("got %q, %v; want %s", got, err, ours.Digest)
	}
	// Another platform's manifest must not stand in for ours.
	if got, err := platformManifest([]v1.Descriptor{other, noPlatform}); !errors.Is(err, ErrNoPlatformManifest) {
		t.Errorf("got %q, %v; want ErrNoPlatformManifest", got, err)
	}
}
