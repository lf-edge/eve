// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumehandlers

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/diskmetrics"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// newFileVolume makes a volume with its layer directory and returns its
// handler. It runs the real qemu-img.
func newFileVolume(t *testing.T, format zconfig.Format, ext string) (*volumeHandlerFile, string) {
	t.Helper()
	if _, err := os.Stat("/usr/bin/qemu-img"); err != nil {
		t.Skipf("qemu-img is needed: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "volumes")
	assert.NoError(t, os.Mkdir(dir, 0700))
	volume := filepath.Join(dir, "volume#0."+ext)
	qemuImg(t, "create", "-f", ext, volume, "1M")
	assert.NoError(t, layers.Ensure(volume))
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", os.Getpid())
	status := &types.VolumeStatus{FileLocation: volume, ContentFormat: format}
	return &volumeHandlerFile{commonVolumeHandler: commonVolumeHandler{status: status, log: log}}, volume
}

func qemuImg(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/qemu-img", args...).CombinedOutput()
	assert.NoError(t, err, string(out))
	return string(out)
}

// A raw volume could not have a snapshot before there were layers.
func TestFileSnapshotOfARawVolume(t *testing.T) {
	handler, volume := newFileVolume(t, zconfig.Format_RAW, "raw")
	assert.Equal(t, layers.SizeToFreeze(volume), handler.SpaceToFreeze(), "the first snapshot replaces none")
	meta, created, err := handler.CreateSnapshot("one")
	assert.NoError(t, err)
	assert.False(t, created.IsZero())
	assert.Equal(t, handler.SnapshotMeta("one"), meta, "the record names the layer before it is made")
	assert.Equal(t, layers.LayerPath(volume, "one"), meta)
	assert.NoError(t, handler.VerifyImage(), "a raw image has nothing to check")

	// The size of the volume on disk includes what the snapshot keeps.
	frozen := layers.FrozenSize(volume)
	assert.NotZero(t, frozen)
	top, err := diskmetrics.GetImgInfo(handler.log, layers.VolumePath(volume))
	assert.NoError(t, err)
	handler.status.FileLocation = layers.VolumePath(volume)
	onDisk, _, _, _, err := handler.GetVolumeDetails()
	assert.NoError(t, err)
	assert.Equal(t, top.ActualSize+frozen, onDisk)
	// So does what volumemgr counts for it when it admits other volumes.
	handler.volumeManager = &mockVolumeMgr{config: &types.VolumeConfig{}}
	handler.status.MaxVolSize = 1 << 20
	assert.Equal(t, uint64(1<<20)+frozen, handler.UsageFromStatus())
	// The size of the volume is set aside for its newest file, so deleting
	// this snapshot moves the small layer into the file below within that.
	assert.Zero(t, handler.SpaceToMerge(meta))
	assert.Zero(t, handler.SpaceToMerge("a snapshot inside the image"))
	// Another snapshot freezes the layer, and merging it then needs room
	// for its data next to it.
	layer := layers.SizeToFreeze(volume)
	assert.NotZero(t, layer)
	assert.Equal(t, 2*layer, handler.SpaceToFreeze(),
		"a new snapshot replaces this one, which is merged then")
	// The file below cannot outgrow the size of the volume.
	handler.status.MaxVolSize = layers.FrozenSize(volume) + 4096
	assert.Equal(t, layer+4096, handler.SpaceToFreeze())
	handler.status.MaxVolSize = 1 << 20
	handler.status.FileLocation = volume

	assert.NoError(t, handler.PrepareRollback(meta))
	assert.FileExists(t, meta.(string)+".new", "what can fail of a rollback is done")
	handler.CancelRollback(meta)
	assert.NoFileExists(t, meta.(string)+".new")
	assert.Error(t, handler.PrepareRollback(layers.LayerPath(volume, "none")))

	before, err := os.Stat(meta.(string))
	assert.NoError(t, err)
	assert.NoError(t, handler.RollbackToSnapshot(meta))
	after, err := os.Stat(meta.(string))
	assert.NoError(t, err)
	assert.False(t, os.SameFile(before, after), "a rollback puts a new layer in place of the old one")
	assert.NoError(t, handler.DeleteSnapshot(meta))
	assert.NoFileExists(t, meta.(string))
	assert.FileExists(t, volume)
}

func TestFileSnapshotOfAnUnsupportedFormat(t *testing.T) {
	handler, _ := newFileVolume(t, zconfig.Format_VMDK, "vmdk")
	assert.Nil(t, handler.SnapshotMeta("one"))
	_, _, err := handler.CreateSnapshot("one")
	assert.ErrorContains(t, err, "unsupported format")
}

// An EVE without layers put its snapshots into the image file. After a
// newer snapshot, that file is below a layer.
func TestFileDeleteOfASnapshotInsideTheImageBelowALayer(t *testing.T) {
	handler, volume := newFileVolume(t, zconfig.Format_QCOW2, "qcow2")
	qemuImg(t, "snapshot", "-c", "old", volume)
	base := filepath.Join(layers.Dir(volume), "base.qcow2")
	_, _, err := handler.CreateSnapshot("one")
	assert.NoError(t, err)
	assert.Contains(t, qemuImg(t, "snapshot", "-l", base), "old")

	assert.ErrorContains(t, handler.RollbackToSnapshot("old"), "RollbackToSnapshot",
		"the layer above would be mixed with it")
	assert.NoError(t, handler.DeleteSnapshot("old"))
	assert.NotContains(t, qemuImg(t, "snapshot", "-l", base), "old")
}

// volumemgr lets an app start on a volume after a failed action only if the
// images passed a check, and keeps it from starting if they could not be
// checked.
func TestFileSnapshotFailureTellsIfTheVolumeCanBeUsed(t *testing.T) {
	handler, volume := newFileVolume(t, zconfig.Format_QCOW2, "qcow2")
	meta, _, err := handler.CreateSnapshot("one")
	assert.NoError(t, err)

	_, _, err = handler.CreateSnapshot("one")
	var sound *diskmetrics.SoundImageError
	assert.ErrorAs(t, err, &sound, "the layer exists, and the images are fine")

	// The layer names an image below it that is gone.
	assert.NoError(t, os.Remove(filepath.Join(layers.Dir(volume), "base.qcow2")))
	assert.ErrorIs(t, handler.VerifyImage(), diskmetrics.ErrImageNotVerified)
	assert.ErrorIs(t, handler.DeleteSnapshot(meta), diskmetrics.ErrImageNotVerified)
	assert.ErrorIs(t, handler.RollbackToSnapshot(meta), diskmetrics.ErrImageNotVerified)
}

// A VM that has the volume in use has its images open: qemu-img can neither
// check them nor delete a snapshot inside one, and the VM goes on with them.
func TestFileSnapshotFailureOnAVolumeThatAVMUses(t *testing.T) {
	handler, volume := newFileVolume(t, zconfig.Format_QCOW2, "qcow2")
	qemuImg(t, "snapshot", "-c", "old", volume)
	// Nothing listens there: what has to work does not get as far as the VM.
	handler.UseVM(&layers.VM{Socket: filepath.Join(t.TempDir(), "qmp")})

	var sound *diskmetrics.SoundImageError
	assert.ErrorAs(t, handler.DeleteSnapshot("old"), &sound)
	assert.Contains(t, qemuImg(t, "snapshot", "-l", volume), "old")

	meta, _, err := handler.CreateSnapshot("one")
	assert.NoError(t, err)
	// The layer names an image below it that is gone: no check gets to it.
	assert.NoError(t, os.Remove(filepath.Join(layers.Dir(volume), "base.qcow2")))
	err = handler.DeleteSnapshot(meta)
	assert.ErrorAs(t, err, &sound)
	assert.NotErrorIs(t, err, diskmetrics.ErrImageNotVerified)
}
