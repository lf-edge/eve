// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"

	"github.com/containerd/containerd/mount"
	"github.com/sirupsen/logrus"
)

// The mount operations mountSnapshot uses, replaced in tests.
var (
	mountAt = func(m mount.Mount, target string) error { return m.Mount(target) }
	unmount = func(target string) error { return mount.Unmount(target, 0) }
)

// mountSnapshot mounts the mounts that describe a snapshot on target and
// leaves that single mount there.
//
// containerd before v2.2 describes a snapshot with one mount. The erofs
// snapshotter of v2.2 returns an erofs mount for each parent layer, then
// the snapshot's own overlay, typed "format/mkdir/overlay", whose lowerdir
// names those layers by template: "{{ mount 0 }}", "{{ overlay 0 2 }}".
// containerd's mount manager fills the templates in when it mounts the
// list, and the v1.7 client vendored here has no mount manager. So each
// layer is mounted on a directory of its own, the overlay is mounted with
// those directories filled in, and the layers are unmounted again:
// overlayfs keeps its own reference to every layer, and with it the loop
// device, until the overlay is unmounted.
func mountSnapshot(mounts []mount.Mount, target string) error {
	if len(mounts) == 0 {
		return errors.New("the snapshot has no mounts")
	}
	last := len(mounts) - 1
	var layersDir string
	if last > 0 {
		var err error
		if layersDir, err = os.MkdirTemp("", "snapshot-layers-"); err != nil {
			return err
		}
	}
	var layers []string
	defer func() {
		for i := len(layers) - 1; i >= 0; i-- {
			if err := unmount(layers[i]); err != nil {
				logrus.Warnf("mountSnapshot: unmount layer %s: %v", layers[i], err)
				continue
			}
			_ = os.Remove(layers[i])
		}
		if layersDir != "" {
			_ = os.Remove(layersDir)
		}
	}()
	for i, m := range mounts {
		resolved, err := resolveMount(m, layers)
		if err != nil {
			return err
		}
		mountpoint := target
		if i < last {
			mountpoint = filepath.Join(layersDir, strconv.Itoa(i))
			if err := os.Mkdir(mountpoint, 0700); err != nil {
				return err
			}
		}
		if err := mountAt(resolved, mountpoint); err != nil {
			if i < last {
				_ = os.Remove(mountpoint)
			}
			return fmt.Errorf("mount %s %s on %s: %w", resolved.Type, resolved.Source, mountpoint, err)
		}
		if i < last {
			layers = append(layers, mountpoint)
		}
	}
	return nil
}

// resolveMount turns a mount as containerd describes it into one the
// kernel takes, given the mountpoints of the mounts before it. Of the
// type prefixes containerd's mount manager handles, "format/" fills in
// the templates and "mkdir/" creates the directories named by
// X-containerd.mkdir.path options, which only the snapshotter's block
// mode, refused here with its "mkfs/" mount, sets.
func resolveMount(m mount.Mount, mountpoints []string) (mount.Mount, error) {
	prefixes := strings.Split(m.Type, "/")
	format := false
	for _, p := range prefixes[:len(prefixes)-1] {
		switch p {
		case "format":
			format = true
		case "mkdir":
		default:
			return m, fmt.Errorf("unsupported mount type %q", m.Type)
		}
	}
	resolved := mount.Mount{Type: prefixes[len(prefixes)-1], Source: m.Source}
	for _, o := range m.Options {
		if strings.HasPrefix(o, "X-containerd.") {
			return m, fmt.Errorf("unsupported option %q of mount type %q", o, m.Type)
		}
		resolved.Options = append(resolved.Options, o)
	}
	if !format {
		return resolved, nil
	}
	var err error
	if resolved.Source, err = fillTemplates(resolved.Source, mountpoints); err != nil {
		return m, err
	}
	for i, o := range resolved.Options {
		if resolved.Options[i], err = fillTemplates(o, mountpoints); err != nil {
			return m, err
		}
	}
	return resolved, nil
}

// fillTemplates fills in containerd's mount templates: "{{ mount N }}" is
// the mountpoint of mount N and "{{ overlay A B }}" the mountpoints of
// mounts A to B, either way round, as an overlay lowerdir.
func fillTemplates(s string, mountpoints []string) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	at := func(i int) (string, error) {
		if i < 0 || i >= len(mountpoints) {
			return "", fmt.Errorf("mount %d out of range: %d mounts before it", i, len(mountpoints))
		}
		return mountpoints[i], nil
	}
	funcs := template.FuncMap{
		"mount": at,
		"overlay": func(start, end int) (string, error) {
			step := 1
			if start > end {
				step = -1
			}
			var dirs []string
			for i := start; ; i += step {
				dir, err := at(i)
				if err != nil {
					return "", err
				}
				dirs = append(dirs, dir)
				if i == end {
					return strings.Join(dirs, ":"), nil
				}
			}
		},
	}
	t, err := template.New("").Funcs(funcs).Parse(s)
	if err != nil {
		return "", fmt.Errorf("mount template %q: %w", s, err)
	}
	var b bytes.Buffer
	if err := t.Execute(&b, nil); err != nil {
		return "", fmt.Errorf("mount template %q: %w", s, err)
	}
	return b.String(), nil
}
