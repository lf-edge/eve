// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"slices"
	"strings"
	"testing"
)

func driveArgs(args []string) []string {
	var drives []string
	for i, arg := range args {
		if arg == "-drive" && i+1 < len(args) {
			drives = append(drives, args[i+1])
		}
	}
	return drives
}

func TestQemuDiskCache(t *testing.T) {
	disks := []DiskImage{{Path: "/images/a.qcow2"}, {Path: "/images/b.raw", Format: DiskImageFormatRaw}}
	for _, cache := range []string{"", "unsafe"} {
		dev := &qemuDevice{
			name:      "dev",
			spec:      DeviceSpec{CPUs: 1, MemoryBytes: 1 << 30, Disks: disks},
			diskCache: cache,
		}
		drives := driveArgs(dev.buildArgs())
		if len(drives) != len(disks) {
			t.Fatalf("cache %q: want %d drives, got %v", cache, len(disks), drives)
		}
		for _, drive := range drives {
			hasCache := strings.Contains(drive, ",cache=")
			if cache == "" && hasCache {
				t.Errorf("default cache: drive %q sets a cache mode", drive)
			}
			if cache != "" && !strings.HasSuffix(drive, ",cache="+cache) {
				t.Errorf("cache %q: drive %q does not set it", cache, drive)
			}
		}
	}
}

func TestNewQemuProviderDiskCache(t *testing.T) {
	for _, mode := range append(slices.Clone(qemuDiskCacheModes), "") {
		if _, err := NewQemuProvider(QemuProviderConf{DiskCache: mode}); err != nil {
			t.Errorf("mode %q rejected: %v", mode, err)
		}
	}
	if _, err := NewQemuProvider(QemuProviderConf{DiskCache: "fast"}); err == nil {
		t.Error("mode \"fast\" accepted")
	}
}
