// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/containerd/containerd/mount"
)

// fakeMounts records the mount operations of mountSnapshot.
type fakeMounts struct {
	ops     []string
	mounted map[string]mount.Mount
	failAt  string // a mountpoint whose mount fails
}

func withFakeMounts(t *testing.T) *fakeMounts {
	f := &fakeMounts{mounted: map[string]mount.Mount{}}
	oldMount, oldUnmount := mountAt, unmount
	t.Cleanup(func() { mountAt, unmount = oldMount, oldUnmount })
	mountAt = func(m mount.Mount, target string) error {
		if _, err := os.Stat(target); err != nil {
			return err
		}
		if target == f.failAt {
			return errors.New("refused")
		}
		f.ops = append(f.ops, fmt.Sprintf("mount %s %s %s", m.Type, m.Source, target))
		f.mounted[target] = m
		return nil
	}
	unmount = func(target string) error {
		if _, ok := f.mounted[target]; !ok {
			return fmt.Errorf("%s is not mounted", target)
		}
		f.ops = append(f.ops, "unmount "+target)
		delete(f.mounted, target)
		return nil
	}
	return f
}

// The mounts are the ones containerd's snapshotters return for an active
// snapshot (overlayfs and erofs v2.1.5, erofs v2.2.10), with their paths.
func TestMountSnapshot(t *testing.T) {
	snaps := "/var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots"
	layer := func(id string) mount.Mount {
		return mount.Mount{Type: "erofs", Source: filepath.Join(snaps, id, "layer.erofs"), Options: []string{"ro", "loop"}}
	}
	work, upper := "workdir="+filepath.Join(snaps, "4", "work"), "upperdir="+filepath.Join(snaps, "4", "fs")
	overlay := func(mtype, lower string) mount.Mount {
		return mount.Mount{Type: mtype, Source: "overlay", Options: []string{"index=off", work, upper, "lowerdir=" + lower}}
	}
	for _, tc := range []struct {
		name   string
		mounts []mount.Mount
		layers int    // the layers mounted on their own before the overlay
		lower  string // the overlay's lowerdir, <dir> the layers' directory
	}{
		{
			name:   "one overlay with literal lowerdirs",
			mounts: []mount.Mount{overlay("overlay", "/a/fs:/b/fs")},
			lower:  "/a/fs:/b/fs",
		},
		{
			name:   "v2.2 one parent",
			mounts: []mount.Mount{layer("3"), overlay("format/mkdir/overlay", "{{ mount 0 }}")},
			layers: 1,
			lower:  "<dir>/0",
		},
		{
			name:   "v2.2 three parents",
			mounts: []mount.Mount{layer("3"), layer("2"), layer("1"), overlay("format/mkdir/overlay", "{{ overlay 0 2 }}")},
			layers: 3,
			lower:  "<dir>/0:<dir>/1:<dir>/2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := withFakeMounts(t)
			target := t.TempDir()
			if err := mountSnapshot(tc.mounts, target); err != nil {
				t.Fatal(err)
			}
			if len(f.ops) != 2*tc.layers+1 {
				t.Fatalf("operations %q, want %d layer mounts, the overlay and the layer unmounts", f.ops, tc.layers)
			}
			got, ok := f.mounted[target]
			if len(f.mounted) != 1 || !ok {
				t.Fatalf("mounted %v, want the overlay on %s alone", f.mounted, target)
			}
			var layersDir string
			for i := 0; i < tc.layers; i++ {
				m := tc.mounts[i]
				mp := strings.Fields(f.ops[i])[3]
				layersDir = filepath.Dir(mp)
				if want := fmt.Sprintf("mount erofs %s %s/%d", m.Source, layersDir, i); f.ops[i] != want {
					t.Errorf("operation %d is %q, want %q", i, f.ops[i], want)
				}
				// Unmounted again in reverse once the overlay holds them.
				if want := "unmount " + mp; f.ops[2*tc.layers-i] != want {
					t.Errorf("operation %d is %q, want %q", 2*tc.layers-i, f.ops[2*tc.layers-i], want)
				}
			}
			want := []string{"index=off", work, upper, "lowerdir=" + strings.ReplaceAll(tc.lower, "<dir>", layersDir)}
			if got.Type != "overlay" || got.Source != "overlay" || !reflect.DeepEqual(got.Options, want) {
				t.Errorf("overlay mount %+v, want type overlay, options %q", got, want)
			}
			if layersDir != "" {
				if _, err := os.Stat(layersDir); !os.IsNotExist(err) {
					t.Errorf("layers directory %s left behind: %v", layersDir, err)
				}
			}
		})
	}
}

// When the overlay cannot be mounted, the layers mounted for it are
// unmounted and nothing is left behind.
func TestMountSnapshotCleansUpWhenTheOverlayFails(t *testing.T) {
	f := withFakeMounts(t)
	target := t.TempDir()
	f.failAt = target
	mounts := []mount.Mount{
		{Type: "erofs", Source: "/s/2/layer.erofs", Options: []string{"ro", "loop"}},
		{Type: "erofs", Source: "/s/1/layer.erofs", Options: []string{"ro", "loop"}},
		{Type: "format/mkdir/overlay", Source: "overlay", Options: []string{"upperdir=/s/3/fs", "lowerdir={{ overlay 0 1 }}"}},
	}
	if err := mountSnapshot(mounts, target); err == nil {
		t.Fatal("expected the overlay's error")
	}
	if len(f.mounted) != 0 {
		t.Errorf("left mounted: %v", f.mounted)
	}
	layersDir := filepath.Dir(strings.Fields(f.ops[0])[3])
	if _, err := os.Stat(layersDir); !os.IsNotExist(err) {
		t.Errorf("layers directory %s left behind: %v", layersDir, err)
	}
}

// The snapshotter's block mode formats a writable image first, which
// needs containerd's mount manager: refused before anything is mounted.
func TestMountSnapshotRefusesBlockMode(t *testing.T) {
	f := withFakeMounts(t)
	mounts := []mount.Mount{
		{Type: "mkfs/ext4", Source: "/s/3/rwlayer.img", Options: []string{"X-containerd.mkfs.fs=ext4", "rw", "loop"}},
		{Type: "erofs", Source: "/s/2/layer.erofs", Options: []string{"ro", "loop"}},
		{Type: "format/mkdir/overlay", Source: "overlay", Options: []string{
			"X-containerd.mkdir.path={{ mount 0 }}/upper:0755", "upperdir={{ mount 0 }}/upper", "lowerdir={{ mount 1 }}"}},
	}
	err := mountSnapshot(mounts, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "mkfs/ext4") {
		t.Fatalf("got %v, want an error naming the mkfs/ext4 mount", err)
	}
	if len(f.ops) != 0 {
		t.Errorf("operations %q, want none", f.ops)
	}
}

func TestFillTemplates(t *testing.T) {
	mps := []string{"/m/0", "/m/1", "/m/2"}
	for _, tc := range []struct {
		in, want string
		wantErr  bool
	}{
		{in: "upperdir=/s/3/fs", want: "upperdir=/s/3/fs"},
		{in: "lowerdir={{ mount 1 }}", want: "lowerdir=/m/1"},
		{in: "lowerdir={{ overlay 0 2 }}", want: "lowerdir=/m/0:/m/1:/m/2"},
		{in: "lowerdir={{ overlay 2 1 }}", want: "lowerdir=/m/2:/m/1"},
		{in: "lowerdir={{ overlay 1 1 }}", want: "lowerdir=/m/1"},
		{in: "{{ mount 3 }}", wantErr: true},
		{in: "{{ overlay 0 3 }}", wantErr: true},
		{in: "{{ source 0 }}", wantErr: true},
	} {
		got, err := fillTemplates(tc.in, mps)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: got %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}
