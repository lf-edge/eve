// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package layers

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
)

// qemuImgTimeout bounds one qemu-img command. A merge copies everything the
// guest wrote since the snapshot.
const qemuImgTimeout = 24 * time.Hour

// Image is one file of a volume, as "qemu-img info" reports it.
type Image struct {
	Filename    string `json:"filename"`
	Format      string `json:"format"`
	VirtualSize uint64 `json:"virtual-size"`
	Snapshots   []struct {
		Name string `json:"name"`
	} `json:"snapshots"`
}

func qemuImg(log *base.LogObject, args ...string) error {
	log.Noticef("qemu-img %s", strings.Join(args, " "))
	output, err := base.Exec(log, "/usr/bin/qemu-img", args...).
		WithUnlimitedTimeout(qemuImgTimeout).CombinedOutput()
	if err != nil {
		return fmt.Errorf("qemu-img %s failed: %w, %s", args[0], err, output)
	}
	return nil
}

// Chain returns the files of the volume at volumePath by their names in the
// layer directory, the top first. The order of the layers is nowhere but in
// their headers.
func Chain(log *base.LogObject, volumePath string) ([]Image, error) {
	top := Top(volumePath)
	args := []string{"info", "-U", "--backing-chain", "--output=json", top}
	if format := formatOf(top); format != "" {
		args = append([]string{"info", "-f", format}, args[1:]...)
	}
	output, err := base.Exec(log, "/usr/bin/qemu-img", args...).WithUnlimitedTimeout(qemuImgTimeout).Output()
	if err != nil {
		return nil, fmt.Errorf("qemu-img info of %s failed: %w", top, err)
	}
	var chain []Image
	if err := json.Unmarshal(output, &chain); err != nil {
		return nil, fmt.Errorf("qemu-img info of %s: %w", top, err)
	}
	for _, image := range chain {
		// A file that is in the chain under a name that cannot be looked
		// up would pass for unused.
		if _, err := os.Stat(image.Filename); err != nil {
			return nil, err
		}
		if format := formatOf(image.Filename); format != "" && image.Format != format {
			return nil, fmt.Errorf("image %s is opened as %s", image.Filename, image.Format)
		}
	}
	return chain, nil
}

// formatOf returns the format that an image of a volume has by its name, or
// "" for a name that tells none. The format of a raw or qcow2 volume is never
// asked of qemu-img: a guest can write the header of a qcow2 image to its raw
// disk, with any file of the host as the image below it.
func formatOf(file string) string {
	switch filepath.Ext(file) {
	case ".raw":
		return "raw"
	case ".qcow2":
		return "qcow2"
	}
	return ""
}

// LayerPath returns the file that holds what is written to the volume at
// volumePath after the snapshot.
func LayerPath(volumePath, snapshotID string) string {
	return filepath.Join(Dir(volumePath), snapshotID+".qcow2")
}

// volumeOfLayer returns the volume path that belongs to the layer.
func volumeOfLayer(layer string) string {
	dir := filepath.Dir(layer)
	return VolumePath(filepath.Join(strings.TrimSuffix(filepath.Dir(dir), "-layers"),
		filepath.Base(dir)+".qcow2"))
}

// indexOf returns the place of file in the chain, or -1. It compares the
// files and not their names: a layer taken for unused is removed.
func indexOf(chain []Image, file string) int {
	fi, err := os.Stat(file)
	if err != nil {
		return -1
	}
	for i, image := range chain {
		if other, err := os.Stat(image.Filename); err == nil && os.SameFile(fi, other) {
			return i
		}
	}
	return -1
}

// newLayer creates an empty layer on the image below it. The header names
// that image by its name in the layer directory, which never changes.
func newLayer(log *base.LogObject, layer string, below Image) error {
	if err := qemuImg(log, "create", "-f", "qcow2", "-b", below.Filename, "-F", below.Format, layer); err != nil {
		return err
	}
	if err := fileutils.DirSync(layer); err != nil {
		return err
	}
	return fileutils.DirSync(filepath.Dir(layer))
}

// moveVolumePath makes the volume path a hard link to file and returns it.
// Its name has the format of file. The path is never missing: an EVE that
// does not know the layer directory starts the app on it after a fallback.
func moveVolumePath(volumePath, file string) (string, error) {
	// Only a base can be raw. A layer can have a temporary name.
	format := ".qcow2"
	if filepath.Ext(file) == ".raw" {
		format = ".raw"
	}
	newPath := strings.TrimSuffix(volumePath, filepath.Ext(volumePath)) + format
	tmp := newPath + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Link(file, tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, newPath); err != nil {
		return "", err
	}
	dir := filepath.Dir(newPath)
	if err := fileutils.DirSync(dir); err != nil {
		return "", err
	}
	if newPath != volumePath {
		// Only now: if both names exist after a crash, the raw one counts,
		// and it has the same data as the other at this point.
		if err := os.Remove(volumePath); err != nil {
			return "", err
		}
		if err := fileutils.DirSync(dir); err != nil {
			return "", err
		}
	}
	return newPath, nil
}

// Create puts a new layer on the volume at volumePath and returns its file.
// The files below it do not change from then on: they are the snapshot. The
// volume must not be in use. A failed Create is undone with Delete.
func Create(log *base.LogObject, volumePath, snapshotID string) (string, error) {
	if snapshotID == "" || filepath.Base(snapshotID) != snapshotID {
		return "", fmt.Errorf("%q cannot name a layer", snapshotID)
	}
	volumePath = VolumePath(volumePath)
	layer := LayerPath(volumePath, snapshotID)
	if err := Ensure(volumePath); err != nil {
		return "", fmt.Errorf("no layer directory for volume %s: %w", volumePath, err)
	}
	chain, err := Chain(log, volumePath)
	if err != nil {
		return "", err
	}
	top := chain[0]
	if _, err := os.Lstat(layer); err == nil {
		return "", fmt.Errorf("layer %s exists", layer)
	}
	if err := newLayer(log, layer, top); err != nil {
		return layer, err
	}
	if fi, err := os.Lstat(top.Filename); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		// The volume path is about to name the layer, so the base needs a
		// name of its own. It is the same file as before.
		tmp := top.Filename + ".tmp"
		_ = os.Remove(tmp)
		if err := os.Link(volumePath, tmp); err != nil {
			return layer, err
		}
		if err := os.Rename(tmp, top.Filename); err != nil {
			return layer, err
		}
		if err := fileutils.DirSync(filepath.Dir(layer)); err != nil {
			return layer, err
		}
	}
	// The layer is empty, so both names show the same data.
	_, err = moveVolumePath(volumePath, layer)
	return layer, err
}

// Delete merges the layer into the image below it and removes it, which
// deletes the snapshot that the image below was. A layer that is gone or in
// no chain was merged before, or never used. vm is the VM that has the volume
// in use, if one does. Delete can be run again after a crash at any point.
func Delete(log *base.LogObject, layer string, vm *VM) error {
	err := deleteLayer(log, layer, vm)
	if err != nil && vm != nil && !vm.Runs() {
		// Nothing starts the VM while the caller holds the lock of the app.
		log.Warnf("Delete(%s): the VM is gone, going on without it: %s", layer, err)
		if err := deleteLayer(log, layer, nil); err != nil {
			return err
		}
		if !errors.Is(err, ErrVMEnded) {
			return nil
		}
	}
	// The layer can be gone and the error still stand: the user has to
	// learn why the VM of the app was ended.
	return err
}

func deleteLayer(log *base.LogObject, layer string, vm *VM) error {
	if _, err := os.Lstat(layer); os.IsNotExist(err) {
		return nil
	}
	// mergeErr is of a merge that the VM made: it stands also when the files
	// show that the layer is merged.
	var mergeErr error
	volumePath := volumeOfLayer(layer)
	chain, err := Chain(log, volumePath)
	if err != nil {
		return err
	}
	if i := indexOf(chain, layer); i >= 0 {
		if i+1 == len(chain) {
			return fmt.Errorf("layer %s has no image below it", layer)
		}
		below := chain[i+1]
		if snapshots := chain[i].Snapshots; len(snapshots) > 0 {
			// Taken by an EVE without layers that ran after a fallback.
			return fmt.Errorf("layer %s holds the snapshot %s, which has to be deleted first",
				layer, snapshots[0].Name)
		}
		live, merged := false, false
		if vm != nil {
			live, mergeErr = mergeLive(log, *vm, volumePath, layer, below.Filename, chain[i].VirtualSize)
			// The answers of the VM do not tell if the layer is merged:
			// the files do.
			now, err := Chain(log, volumePath)
			switch {
			case err != nil && mergeErr != nil:
				return mergeErr
			case err != nil:
				return err
			case indexOf(now, layer) < 0:
				// The VM changes the header of the layer above without
				// a sync of its own.
				for _, image := range now {
					if err := fileutils.DirSync(image.Filename); err != nil {
						return err
					}
				}
				merged = true
			case mergeErr != nil:
				return mergeErr
			case live:
				return fmt.Errorf("layer %s is still in use after its merge", layer)
			}
		}
		switch {
		case merged:
		case vm != nil:
			// Made for a snapshot that the VM did not switch to, so the
			// layer is empty. qemu-img cannot open what the VM writes to.
			_, files, err := vm.drive(below.Filename)
			if err != nil {
				return err
			}
			if i != 0 || len(files) == 0 || files[0] != below.Filename {
				return fmt.Errorf("the VM writes neither to %s nor to %s", layer, below.Filename)
			}
			if _, err := moveVolumePath(volumePath, below.Filename); err != nil {
				return err
			}
		default:
			if err := qemuImg(log, "commit", "-d", layer); err != nil {
				return err
			}
			if i == 0 {
				_, err = moveVolumePath(volumePath, below.Filename)
			} else {
				// The header alone: the image below has the data now.
				// shortcut: qemu-img rewrites the header in place, as QEMU does
				// in a live merge. A power cut in that write can break it on a
				// disk with 512 byte sectors; rebase a copy and rename it if
				// that ever shows.
				above := chain[i-1].Filename
				if err = qemuImg(log, "rebase", "-u", "-b", below.Filename, "-F", below.Format, above); err == nil {
					err = fileutils.DirSync(above)
				}
			}
			if err != nil {
				return err
			}
		}
		// The layer goes, so its data has to be safe in the image below.
		if err := fileutils.DirSync(below.Filename); err != nil {
			return err
		}
	}
	if err := os.Remove(layer); err != nil {
		return err
	}
	if err := fileutils.DirSync(filepath.Dir(layer)); err != nil {
		return err
	}
	return mergeErr
}

// SizeToFreeze returns how much disk the newest file of the volume uses: what
// a snapshot of the volume keeps from then on, next to a new file that can
// grow to the size of the volume again.
func SizeToFreeze(volumePath string) uint64 {
	return sizeOnDisk(Top(volumePath))
}

// mergeSlack is how much a running guest may add to its newest layer while
// that layer is merged.
var mergeSlack uint64 = 1 << 30

// MergeRoom returns how much room on disk the merge of the layer needs until
// it is over, beyond what the volume has set aside: the image below grows by
// the data of the layer that it lacks, before the layer goes. volumeSize is
// the size of the disk that the guest sees, which an image does not outgrow
// and which is set aside for the newest file. live is for a VM that has the
// volume open: its guest goes on writing to the newest layer, see mergeLive.
func MergeRoom(log *base.LogObject, layer string, volumeSize uint64, live bool) (uint64, error) {
	return mergeRoom(log, layer, volumeSize, live, false)
}

// ReplaceRoom returns the room that the merge of the newest layer of the
// volume needs once a new snapshot has made it a file that is kept as it is.
func ReplaceRoom(log *base.LogObject, volumePath string, volumeSize uint64) (uint64, error) {
	return mergeRoom(log, Top(volumePath), volumeSize, false, true)
}

func mergeRoom(log *base.LogObject, layer string, volumeSize uint64, live, kept bool) (uint64, error) {
	chain, err := Chain(log, volumeOfLayer(layer))
	if err != nil {
		return 0, err
	}
	i := indexOf(chain, layer)
	if i < 0 || i+1 == len(chain) {
		return 0, nil
	}
	holds := sizeOnDisk(layer)
	if live && i == 0 {
		holds += mergeSlack
	}
	below := sizeOnDisk(chain[i+1].Filename)
	if below >= volumeSize {
		return 0, nil
	}
	room := min(holds, volumeSize-below)
	if i == 0 && !kept {
		room -= min(room, volumeSize-min(volumeSize, holds))
	}
	return room, nil
}

// PrepareRollback does what can fail of a rollback to the snapshot of the
// layer, and leaves the volume as it is: it makes the empty layer that is to
// take the place of the layer. CancelRollback removes it again.
func PrepareRollback(log *base.LogObject, layer string) error {
	volumePath := volumeOfLayer(layer)
	fresh := layer + ".new"
	if Top(volumePath) == fresh {
		// A rollback that was cut off has the volume on it.
		return nil
	}
	chain, err := Chain(log, volumePath)
	if err != nil {
		return err
	}
	i := indexOf(chain, layer)
	if i < 0 || i+1 == len(chain) {
		return fmt.Errorf("volume %s has no layer %s", volumePath, layer)
	}
	_ = os.Remove(fresh)
	return newLayer(log, fresh, chain[i+1])
}

// CancelRollback removes what PrepareRollback made, unless the volume is on
// it.
func CancelRollback(layer string) {
	if fresh := layer + ".new"; Top(volumeOfLayer(layer)) != fresh {
		_ = os.Remove(fresh)
	}
}

// Rollback puts the volume back to the snapshot of the layer: the empty
// layer of PrepareRollback takes its place, which Rollback makes if it is not
// there, and the layers above it are dropped. The volume path names the old
// top until then and the snapshot from then on, never a mix. The volume must
// not be in use. Rollback can be run again after a crash at any point.
func Rollback(log *base.LogObject, layer string) error {
	volumePath := volumeOfLayer(layer)
	dir := filepath.Dir(layer)
	fresh := layer + ".new"
	if Top(volumePath) != fresh {
		if _, err := os.Stat(fresh); err != nil {
			if err := PrepareRollback(log, layer); err != nil {
				return err
			}
		}
		if _, err := moveVolumePath(volumePath, fresh); err != nil {
			return err
		}
	}
	if err := os.Rename(fresh, layer); err != nil {
		return err
	}
	// What the volume no longer uses: the layers that were above.
	chain, err := Chain(log, volumePath)
	if err != nil {
		return err
	}
	if indexOf(chain, layer) != 0 {
		return fmt.Errorf("volume %s is not on layer %s after the rollback", volumePath, layer)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if name := filepath.Join(dir, entry.Name()); indexOf(chain, name) < 0 {
			if err := os.Remove(name); err != nil {
				return err
			}
		}
	}
	return fileutils.DirSync(dir)
}
