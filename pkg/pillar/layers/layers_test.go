// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package layers

import (
	"os"
	"path/filepath"
	"testing"
)

// newVolume makes an empty volume file and returns its path.
func newVolume(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "volumes")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	volume := filepath.Join(dir, name)
	if err := os.WriteFile(volume, nil, 0600); err != nil {
		t.Fatal(err)
	}
	return volume
}

func TestDirIsNextToTheVolumesDir(t *testing.T) {
	got := Dir("/persist/vault/volumes/7f0e2d1c-0a36-4a59-8f6c-5d3a0e1b2c4d#3.qcow2")
	want := "/persist/vault/volumes-layers/7f0e2d1c-0a36-4a59-8f6c-5d3a0e1b2c4d#3"
	if got != want {
		t.Errorf("Dir() = %s, want %s", got, want)
	}
}

func TestTopOfVolumeWithoutLayerDirIsTheVolume(t *testing.T) {
	volume := newVolume(t, "v#0.raw")
	if got := Top(volume); got != volume {
		t.Errorf("Top() = %s, want %s", got, volume)
	}
}

func TestEnsureGivesTheVolumeANameThatStays(t *testing.T) {
	volume := newVolume(t, "v#0.raw")
	for range 2 {
		if err := Ensure(volume); err != nil {
			t.Fatal(err)
		}
	}
	base := filepath.Join(Dir(volume), "base.raw")
	if got := Top(volume); got != base {
		t.Errorf("Top() = %s, want %s", got, base)
	}
	// An EVE that does not know the layer directory removes only the volume.
	// A second hard link would keep the space of the volume.
	fi, err := os.Lstat(base)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("%s is not a soft link", base)
	}
}

func TestTopIsTheFileThatTheVolumeLinks(t *testing.T) {
	volume := newVolume(t, "v#0.qcow2")
	dir := Dir(volume)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "base.qcow2"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	layer := filepath.Join(dir, "snapshot.qcow2")
	if err := os.Link(volume, layer); err != nil {
		t.Fatal(err)
	}
	if got := Top(volume); got != layer {
		t.Errorf("Top() = %s, want %s", got, layer)
	}
	if err := Ensure(volume); err != nil {
		t.Errorf("Ensure() of a volume that has its name: %v", err)
	}
}

func TestEnsureLeavesFilesOfAnotherVolume(t *testing.T) {
	volume := newVolume(t, "v#0.raw")
	dir := Dir(volume)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "base.raw")
	if err := os.WriteFile(foreign, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(volume); err == nil {
		t.Error("Ensure() took a file that is not the volume for its base")
	}
	if data, err := os.ReadFile(foreign); err != nil || string(data) != "data" {
		t.Errorf("the file was changed: %q, %v", data, err)
	}
}

func TestRemoveDeletesTheLayerDir(t *testing.T) {
	volume := newVolume(t, "v#0.raw")
	if err := Remove(volume); err != nil {
		t.Errorf("Remove() without a layer directory: %v", err)
	}
	if err := Ensure(volume); err != nil {
		t.Fatal(err)
	}
	if err := Remove(volume); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Dir(volume)); !os.IsNotExist(err) {
		t.Errorf("the layer directory is still there: %v", err)
	}
	if _, err := os.Stat(volume); err != nil {
		t.Errorf("the volume is gone: %v", err)
	}
}
