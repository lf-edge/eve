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
	"syscall"

	zconfig "github.com/lf-edge/eve-api/go/config"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
)

// Dir returns the layer directory of the volume at volumePath:
// <volumes dir>-layers/<uuid>#<generation>.
func Dir(volumePath string) string {
	dir, file := filepath.Split(volumePath)
	return filepath.Join(filepath.Clean(dir)+"-layers", strings.TrimSuffix(file, filepath.Ext(file)))
}

// VolumePath returns the name that the volume at volumePath has now. A raw
// volume has a qcow2 name while it has a layer: an EVE that does not know
// the layer directory takes the format of a volume from its name. If both
// names are there after a crash, the raw one counts, as it does for that EVE.
func VolumePath(volumePath string) string {
	ext := filepath.Ext(volumePath)
	if ext != ".raw" && ext != ".qcow2" {
		return volumePath
	}
	for _, format := range []string{".raw", ".qcow2"} {
		name := strings.TrimSuffix(volumePath, ext) + format
		if _, err := os.Stat(name); err == nil {
			return name
		}
	}
	return volumePath
}

// FrozenSize returns how much disk the files of the volume below its newest
// one use. They hold the data of its snapshots and do not grow, while the
// newest file can grow to the size of the volume by itself.
func FrozenSize(volumePath string) uint64 {
	top := Top(volumePath)
	dir := Dir(volumePath)
	entries, _ := os.ReadDir(dir)
	var size uint64
	for _, entry := range entries {
		if name := filepath.Join(dir, entry.Name()); name != top {
			size += sizeOnDisk(name)
		}
	}
	return size
}

// sizeOnDisk returns how much disk the file uses, 0 if it is not there. A
// variable so that a test can make a file grow.
var sizeOnDisk = func(file string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat(file, &st) != nil {
		return 0
	}
	return uint64(st.Blocks) * 512
}

// Disk returns the file and the format to start QEMU with, for a disk whose
// config has the volume path and the format from the time it was made.
func Disk(volumePath string, format zconfig.Format) (string, zconfig.Format) {
	top := Top(volumePath)
	switch {
	case top == volumePath:
		return volumePath, format
	case filepath.Ext(top) == ".raw":
		return top, zconfig.Format_RAW
	default:
		return top, zconfig.Format_QCOW2
	}
}

// Top returns the name to start QEMU on: the one that the newest file of the
// volume has in the layer directory. The volume path always names that file,
// but it moves to a new file with a snapshot, and QEMU opens an image again
// by the name it was started with. The volume path can be a hard link, which
// cannot be read like a soft link, so the name is found by comparing files.
// Without a name in the layer directory Top returns volumePath.
func Top(volumePath string) string {
	volumePath = VolumePath(volumePath)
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
	if ext := filepath.Ext(volumePath); ext == ".raw" {
		// Left by a crash while the volume path changed its name.
		_ = os.Remove(strings.TrimSuffix(volumePath, ext) + ".qcow2")
	}
	if Top(volumePath) != volumePath {
		return nil
	}
	dir := Dir(volumePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Fails on a base that is not this volume, and leaves it alone.
	if err := os.Symlink(volumePath, filepath.Join(dir, "base"+filepath.Ext(volumePath))); err != nil {
		return err
	}
	// A layer names the file below it by this directory, so it has to be
	// there after a power cut, with the directories it is in.
	for _, created := range []string{dir, filepath.Dir(dir), filepath.Dir(filepath.Dir(dir))} {
		if err := fileutils.DirSync(created); err != nil {
			return err
		}
	}
	return nil
}

// Remove deletes the layer directory of the volume at volumePath.
func Remove(volumePath string) error {
	return os.RemoveAll(Dir(volumePath))
}
