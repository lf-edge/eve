// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package layers keeps the layer directory of a file volume: the names of
// its image files that never change. QEMU opens an image again by the name
// it was started with, and the volume path will name another file once a
// snapshot puts a layer on the volume.
package layers

import (
	"os"
	"path/filepath"
	"strings"
)

// Dir returns the layer directory of the volume at volumePath:
// <volumes dir>-layers/<uuid>#<generation>.
func Dir(volumePath string) string {
	dir, file := filepath.Split(volumePath)
	return filepath.Join(filepath.Clean(dir)+"-layers", strings.TrimSuffix(file, filepath.Ext(file)))
}

// Top returns the name to start QEMU on: the one that the newest file of the
// volume has in the layer directory. The volume path always names that file,
// but it moves to a new file with a snapshot, and QEMU opens an image again
// by the name it was started with. The volume path can be a hard link, which
// cannot be read like a soft link, so the name is found by comparing files.
// Without a name in the layer directory Top returns volumePath.
func Top(volumePath string) string {
	volume, err := os.Stat(volumePath)
	if err != nil {
		return volumePath
	}
	dir := Dir(volumePath)
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		name := filepath.Join(dir, entry.Name())
		if fi, err := os.Stat(name); err == nil && os.SameFile(fi, volume) {
			return name
		}
	}
	return volumePath
}

// Ensure gives the volume at volumePath its name in the layer directory.
// It is a soft link: an EVE that does not know the layer directory deletes
// a volume by its path alone, and a hard link would keep the space.
func Ensure(volumePath string) error {
	if Top(volumePath) != volumePath {
		return nil
	}
	dir := Dir(volumePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Fails on a base that is not this volume, and leaves it alone.
	return os.Symlink(volumePath, filepath.Join(dir, "base"+filepath.Ext(volumePath)))
}

// Remove deletes the layer directory of the volume at volumePath.
func Remove(volumePath string) error {
	return os.RemoveAll(Dir(volumePath))
}
