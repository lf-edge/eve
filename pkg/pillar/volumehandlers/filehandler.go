// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumehandlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lf-edge/edge-containers/pkg/registry"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/diskmetrics"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

type volumeHandlerFile struct {
	commonVolumeHandler
	// vm has the volume in use, if set
	vm *layers.VM
}

// UseVM tells the handler that this VM has the volume in use, so that the
// handler works through the VM where it has to.
func (handler *volumeHandlerFile) UseVM(vm *layers.VM) {
	handler.vm = vm
}

func (handler *volumeHandlerFile) HandlePrepared() (bool, error) { return true, nil }

func (handler *volumeHandlerFile) HandleCreated() (bool, error) {
	updateVolumeSizes(handler.log, handler, handler.status)
	return true, nil
}

func (handler *volumeHandlerFile) GetVolumeDetails() (uint64, uint64, string, bool, error) {
	_, err := os.Stat(handler.status.FileLocation)
	if err != nil {
		return 0, 0, "", false, fmt.Errorf("GetVolumeSize failed for %s: %v",
			handler.status.FileLocation, err)
	}
	imgInfo, err := diskmetrics.GetImgInfo(handler.log, handler.status.FileLocation)
	if err != nil {
		errStr := fmt.Sprintf("GetVolumeSize/GetImgInfo failed for %s: %v",
			handler.status.FileLocation, err)
		return 0, 0, "", false, errors.New(errStr)
	}
	// The size on disk is that of all files of the volume: a snapshot
	// leaves the data from before it in the files below the newest one.
	return imgInfo.ActualSize + layers.FrozenSize(handler.status.FileLocation), imgInfo.VirtualSize,
		imgInfo.Format, imgInfo.DirtyFlag, nil
}

// UsageFromStatus adds to what the volume itself can grow to the data of its
// snapshots, which is in files that the guest no longer writes to.
func (handler *volumeHandlerFile) UsageFromStatus() uint64 {
	return handler.commonVolumeHandler.UsageFromStatus() + layers.FrozenSize(handler.status.FileLocation)
}

func (handler *volumeHandlerFile) CreateVolume() (string, error) {
	// this is the target location, where we expect the volume to be
	fileLocation := handler.status.PathName()

	createContext := context.Background()

	// we call createCancel to break volume creation process
	// removing of partially created objects must be done inside caller
	createContext, createCancel := context.WithCancel(createContext)

	done := make(chan bool, 1)

	defer func() {
		done <- true
	}()

	go func() {
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				st := handler.volumeManager.LookupVolumeStatus(handler.status.Key())
				//it disappears in case of deleting of volume config
				if st == nil {
					handler.log.Warnf("CreateVolume: VolumeStatus(%s) disappear during creation", handler.status.Key())
					createCancel()
					return
				}
			case <-done:
				createCancel()
				return
			}
		}
	}()

	if _, err := os.Stat(fileLocation); err == nil {
		errStr := fmt.Sprintf("Can not create %s for %s: exists",
			fileLocation, handler.status.Key())
		handler.log.Error(errStr)
		return "", errors.New(errStr)
	}
	if handler.status.ReferenceName != "" {
		// use the edge-containers library to extract the data we need
		puller := registry.Puller{
			Image: handler.status.ReferenceName,
		}

		// redefine createContext and createCancel with values received from cas
		// we call createCancel to cancel creating process
		createContext, createCancel = handler.volumeManager.GetCasClient().CtrNewUserServicesCtx()

		resolver, err := handler.volumeManager.GetCasClient().Resolver(createContext)
		if err != nil {
			errStr := fmt.Sprintf("error getting CAS resolver: %v", err)
			handler.log.Error(errStr)
			return "", errors.New(errStr)
		}
		// create a writer for the file where we want
		f, err := os.Create(fileLocation)
		if err != nil {
			errStr := fmt.Sprintf("error creating target file at %s: %v", fileLocation, err)
			handler.log.Error(errStr)
			return "", errors.New(errStr)
		}
		defer f.Close()
		if _, _, err := puller.Pull(&registry.FilesTarget{Root: f, AcceptHash: true}, 0, false, os.Stderr, resolver); err != nil {
			errStr := fmt.Sprintf("error pulling %s from containerd: %v", handler.status.ReferenceName, err)
			handler.log.Error(errStr)
			return fileLocation, errors.New(errStr)
		}
		if handler.expandableDisk() {
			// Do we need to expand disk?
			if err := handler.maybeResizeDisk(createContext, fileLocation, handler.status.MaxVolSize); err != nil {
				handler.log.Error(err)
				return fileLocation, err
			}
		}
		if err := f.Sync(); err != nil {
			handler.log.Error(err)
			return fileLocation, err
		}
	} else {
		if err := diskmetrics.CreateImg(createContext, handler.log, fileLocation, strings.ToLower(handler.status.ContentFormat.String()), handler.status.MaxVolSize); err != nil {
			handler.log.Error(err)
			return fileLocation, err
		}
		f, err := os.Open(fileLocation)
		if err != nil {
			errStr := fmt.Sprintf("Error opening volume %s: %v",
				fileLocation, err)
			handler.log.Error(errStr)
			return fileLocation, errors.New(errStr)
		}
		defer func() {
			if err := f.Close(); err != nil {
				handler.log.Errorf("error closing volume: %s: %v", fileLocation, err)
			}
		}()
		if err := f.Sync(); err != nil {
			errStr := fmt.Sprintf("Error syncing volume %s: %v", fileLocation, err)
			handler.log.Error(errStr)
			return fileLocation, errors.New(errStr)
		}
	}

	handler.log.Functionf("Extract DONE from %s to %s", handler.status.ReferenceName, fileLocation)

	handler.ensureLayerDir()
	handler.log.Functionf("CreateVolume(%s) DONE", handler.status.Key())
	return fileLocation, nil
}

// ensureLayerDir gives a raw or qcow2 volume its layer directory. A volume
// works without one, so a failure is only logged.
func (handler *volumeHandlerFile) ensureLayerDir() {
	if !handler.layered() {
		return
	}
	if err := layers.Ensure(handler.status.PathName()); err != nil {
		handler.log.Errorf("no layer directory for volume %s: %v", handler.status.Key(), err)
	}
}

// layered tells if the volume has a layer directory, and so can have
// snapshots.
func (handler *volumeHandlerFile) layered() bool {
	format := handler.status.ContentFormat
	return format == zconfig.Format_RAW || format == zconfig.Format_QCOW2
}

func (handler *volumeHandlerFile) DestroyVolume() (string, error) {
	if err := os.RemoveAll(handler.status.FileLocation); err != nil {
		handler.log.Error(err)
		return "", err
	}
	if err := layers.Remove(handler.status.FileLocation); err != nil {
		handler.log.Error(err)
		return "", err
	}
	handler.log.Functionf("destroyVolume(%s) DONE", handler.status.Key())
	return "", nil
}

func (handler *volumeHandlerFile) Populate() (bool, error) {
	if _, err := os.Stat(handler.status.PathName()); err == nil {
		handler.status.FileLocation = handler.status.PathName()
		handler.ensureLayerDir()
		return true, nil
	}
	return false, nil
}

// expandableDisk returns true if we should try to expand disk to the provided max volume size
func (handler *volumeHandlerFile) expandableDisk() bool {
	if handler.status.ContentFormat == zconfig.Format_ISO {
		return false
	}
	return true
}

// Make sure the (virtual) size of the disk is at least maxsizebytes
func (handler *volumeHandlerFile) maybeResizeDisk(ctx context.Context, diskfile string, maxsizebytes uint64) error {
	if maxsizebytes == 0 {
		return nil
	}
	handler.log.Functionf("maybeResizeDisk(%s) current to %d",
		diskfile, maxsizebytes)
	size, resize, err := diskmetrics.CheckResizeDisk(handler.log, diskfile, maxsizebytes)
	if err != nil {
		return fmt.Errorf("maybeResizeDisk checkResizeDisk error: %s", err)
	}
	if resize {
		handler.log.Functionf("maybeResizeDisk(%s) resize to %d",
			diskfile, size)
		return diskmetrics.ResizeImg(ctx, handler.log, diskfile, size)
	}
	return nil
}

// SnapshotMeta returns what CreateSnapshot is going to return for the
// snapshot, or nil if the volume cannot have one.
func (handler *volumeHandlerFile) SnapshotMeta(snapshotID string) interface{} {
	if !handler.layered() {
		return nil
	}
	return layers.LayerPath(handler.status.FileLocation, snapshotID)
}

// CreateSnapshot puts a layer on the volume and returns its file as metadata
func (handler *volumeHandlerFile) CreateSnapshot(snapshotID string) (interface{}, time.Time, error) {
	handler.log.Noticef("CreateSnapshot for a file based volume (%s)", handler.status.FileLocation)
	if !handler.layered() {
		return "", time.Time{}, fmt.Errorf("CreateSnapshot: unsupported format %s", handler.status.ContentFormat.String())
	}
	if handler.vm != nil {
		// What an earlier creation left must not stop this one.
		if err := layers.DropUnused(handler.log, *handler.vm, handler.status.FileLocation); err != nil {
			handler.log.Errorf("CreateSnapshot: %s", err)
			return "", time.Time{}, handler.layerError(err)
		}
	}
	layer, err := layers.Create(handler.log, handler.status.FileLocation, snapshotID)
	if err != nil {
		handler.log.Errorf("CreateSnapshot: %s", err)
		// The layer may be there, and its name is needed to remove it.
		return layer, time.Time{}, handler.layerError(err)
	}
	return layer, time.Now(), nil
}

// layerError checks the image files after a layer command that failed, as
// volumemgr has to know if the volume can still be used.
func (handler *volumeHandlerFile) layerError(err error) error {
	if err == nil {
		return nil
	}
	if handler.vm != nil {
		// qemu-img cannot check what a VM has open, and the VM goes on
		// with the images as it has them.
		return &diskmetrics.SoundImageError{Err: err}
	}
	if verifyErr := handler.VerifyImage(); verifyErr != nil {
		return fmt.Errorf("%w; after: %s", verifyErr, err)
	}
	return &diskmetrics.SoundImageError{Err: err}
}

// VerifyImage checks the image files of the volume and repairs them if
// needed. volumemgr calls it for a volume that a failed snapshot action may
// have left damaged.
func (handler *volumeHandlerFile) VerifyImage() error {
	ctx := context.Background()
	chain, err := layers.Chain(handler.log, handler.status.FileLocation)
	if err != nil {
		return fmt.Errorf("%w: %s", diskmetrics.ErrImageNotVerified, err)
	}
	for _, image := range chain {
		// A raw image has nothing to check.
		if image.Format != "qcow2" {
			continue
		}
		if err := diskmetrics.VerifyImg(ctx, handler.log, image.Filename); err != nil {
			return err
		}
	}
	return nil
}

// snapshotName returns the name of an internal snapshot, which an EVE
// without layers took. The meta of a layer is its path.
func snapshotName(snapshotMeta interface{}) (name string, internal bool, err error) {
	name, ok := snapshotMeta.(string)
	if !ok {
		return "", false, errors.New("snapshotMeta is not a string")
	}
	return name, !filepath.IsAbs(name), nil
}

// SpaceToFreeze returns how much disk a snapshot of the volume takes out of
// what volumemgr can give to others: the data that the volume has now. See
// UsageFromStatus.
func (handler *volumeHandlerFile) SpaceToFreeze() uint64 {
	if !handler.layered() {
		return 0
	}
	volume := handler.status.FileLocation
	// A snapshot that the volume has is deleted once the new one is taken,
	// and that merge needs its room then. Without it the old snapshot
	// would stay.
	room, _ := layers.ReplaceRoom(handler.log, volume, handler.status.MaxVolSize)
	return layers.SizeToFreeze(volume) + room
}

// SpaceToMerge returns how much room on disk the deletion of the snapshot
// needs while it runs. A snapshot inside the image needs none.
func (handler *volumeHandlerFile) SpaceToMerge(snapshotMeta interface{}) uint64 {
	name, internal, err := snapshotName(snapshotMeta)
	if err != nil || internal {
		return 0
	}
	// An error is for the deletion to tell.
	room, _ := layers.MergeRoom(handler.log, name, handler.status.MaxVolSize, handler.vm != nil)
	return room
}

// PrepareRollback does what can fail of a rollback to the snapshot and
// leaves the volume as it is. CancelRollback takes it back. A snapshot inside
// the image has no such step.
func (handler *volumeHandlerFile) PrepareRollback(snapshotMeta interface{}) error {
	name, internal, err := snapshotName(snapshotMeta)
	if err != nil || internal {
		return err
	}
	return handler.layerError(layers.PrepareRollback(handler.log, name))
}

// CancelRollback removes what PrepareRollback left.
func (handler *volumeHandlerFile) CancelRollback(snapshotMeta interface{}) {
	if name, internal, err := snapshotName(snapshotMeta); err == nil && !internal {
		layers.CancelRollback(name)
	}
}

func (handler *volumeHandlerFile) RollbackToSnapshot(snapshotMeta interface{}) error {
	name, internal, err := snapshotName(snapshotMeta)
	switch {
	case err != nil:
	case internal:
		// It fails if the snapshot is below a layer: the volume would
		// show a mix.
		err = diskmetrics.ApplySnapshot(context.Background(), handler.log, handler.status.FileLocation, name)
	default:
		err = handler.layerError(layers.Rollback(handler.log, name))
	}
	if err != nil {
		// %w: volumemgr looks for diskmetrics.ErrImageNotVerified.
		err = fmt.Errorf("RollbackToSnapshot: %w", err)
		handler.log.Error(err)
		return err
	}
	handler.log.Noticef("RollbackToSnapshot for a file based volume (%s) to snapshot (%s)", handler.status.FileLocation, name)
	return nil
}

func (handler *volumeHandlerFile) DeleteSnapshot(snapshotMeta interface{}) error {
	name, internal, err := snapshotName(snapshotMeta)
	switch {
	case err != nil:
	case internal && handler.vm != nil:
		// Not through the VM: this is the deletion that holds up a guest.
		err = &diskmetrics.SoundImageError{Err: fmt.Errorf(
			"snapshot %s is inside an image that the app has in use", name)}
	case internal:
		err = handler.deleteInternalSnapshot(name)
	default:
		err = handler.layerError(layers.Delete(handler.log, name, handler.vm))
	}
	if err != nil {
		handler.log.Errorf("DeleteSnapshot: %s", err)
	}
	return err
}

// deleteInternalSnapshot deletes the snapshot from the image file that has
// it, which is below the layers that were made since.
func (handler *volumeHandlerFile) deleteInternalSnapshot(name string) error {
	file := handler.status.FileLocation
	if chain, err := layers.Chain(handler.log, file); err == nil {
		for _, image := range chain {
			for _, snapshot := range image.Snapshots {
				if snapshot.Name == name {
					file = image.Filename
				}
			}
		}
	}
	return diskmetrics.DeleteSnapshot(context.Background(), handler.log, file, name)
}

func (handler *volumeHandlerFile) GetAllDataSets() ([]types.ImgInfo, error) {
	errStr := fmt.Sprintf("GetAllDataSets not implemented for file volumes")
	handler.log.Error(errStr)
	return nil, errors.New(errStr)
}
