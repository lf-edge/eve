// Copyright (c) 2024 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package volumehandlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/lf-edge/edge-containers/pkg/registry"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"github.com/lf-edge/eve/pkg/pillar/zfs"
	kerr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
)

const imageToQcowScript = "/opt/zededa/bin/copy-image-to-qcow.sh"

// pvcUploadState reports whether CDI was asked to write an image into the
// named PVC and whether it finished. A variable so the content checks can be
// decided in a test without a cluster.
var pvcUploadState = kubeapi.GetPVCUploadState

// findPVC is kubeapi.FindPVC, a variable for the same reason.
var findPVC = kubeapi.FindPVC

// pvcUsers is kubeapi.GetPVCUsers, a variable for the same reason.
var pvcUsers = kubeapi.GetPVCUsers

type volumeHandlerCSI struct {
	commonVolumeHandler
	useVHost bool
	config   *rest.Config
}

// NewCSIHandler is a constructor for the kubernetes CSI handler.
func NewCSIHandler(common commonVolumeHandler, useVHost bool) VolumeHandler {
	return &volumeHandlerCSI{
		commonVolumeHandler: common,
		useVHost:            useVHost,
	}
}

func (handler *volumeHandlerCSI) GetVolumeDetails() (uint64, uint64, string, bool, error) {
	pvcName := handler.status.GetPVCName()
	handler.log.Tracef("GetVolumeDetails called for PVC %s", pvcName)
	imgInfo, err := kubeapi.GetPVCInfo(pvcName, handler.log)
	if err != nil {
		return 0, 0, "", false, fmt.Errorf("GetPVCInfo failed for %s: %v", pvcName, err)
	}
	return imgInfo.ActualSize, imgInfo.VirtualSize, imgInfo.Format,
		imgInfo.DirtyFlag, nil
}

func (handler *volumeHandlerCSI) UsageFromStatus() uint64 {
	cfg := handler.volumeManager.LookupVolumeConfig(handler.status.Key())
	if handler.status.ReadOnly || cfg == nil || cfg.HasNoAppReferences {
		handler.log.Tracef("UsageFromStatus: Volume %s use CurrentSize (ReadOnly=%v cfg==nil:%v)",
			handler.status.GetPVCName(), handler.status.ReadOnly, cfg == nil)
		return uint64(handler.status.CurrentSize)
	}
	handler.log.Tracef("UsageFromStatus: Use MaxVolSize for PVC %s",
		handler.status.GetPVCName())
	return handler.status.MaxVolSize
}

func (handler *volumeHandlerCSI) PrepareVolume() error {
	pvcName := handler.status.GetPVCName()
	handler.log.Noticef("PrepareVolume: waiting for Longhorn before creating PVC %s", pvcName)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 1)
	defer func() {
		done <- struct{}{}
	}()

	// Cancel the Longhorn wait if VolumeStatus disappears (volume config deleted while waiting).
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if handler.volumeManager.LookupVolumeStatus(handler.status.Key()) == nil {
					handler.log.Warnf("PrepareVolume: VolumeStatus(%s) disappeared, cancelling Longhorn wait", pvcName)
					cancel()
					return
				}
			case <-done:
				cancel()
				return
			}
		}
	}()

	if err := handler.volumeManager.GetKubeComponentsGate().Wait(ctx); err != nil {
		return err
	}
	return kubeapi.WaitForLonghornReady(ctx, handler.log, handler.volumeManager.GetNodeName())
}

func (handler *volumeHandlerCSI) HandlePrepared() (bool, error) {
	handler.log.Noticef("HandlePrepared called for PVC %s", handler.status.GetPVCName())
	return true, nil
}

func (handler *volumeHandlerCSI) HandleCreated() (bool, error) {
	pvcName := handler.status.GetPVCName()
	handler.log.Noticef("HandleCreated called for PVC %s", pvcName)

	// A PVC binds and attaches from the moment it exists, whether or not CDI
	// ever wrote the image into it. Reporting the volume created is what lets
	// it reach CREATED_VOLUME, which is the state zedmanager gates app
	// activation on -- so confirm the content actually landed rather than
	// trusting that the upload worker returned. A volume with a ReferenceName
	// must have a completed upload; any other PVC that CDI was asked to fill
	// must not be left partly written.
	state, err := pvcUploadState(pvcName, handler.log)
	if err != nil && handler.status.ReferenceName != "" {
		return false, fmt.Errorf("cannot confirm upload into PVC %s: %w",
			pvcName, err)
	}
	if state == kubeapi.PVCUploadIncomplete ||
		(handler.status.ReferenceName != "" && state != kubeapi.PVCUploadComplete) {
		return false, fmt.Errorf("upload into PVC %s did not complete (upload state %s)",
			pvcName, state)
	}

	// Though we convert container image to PVC, we need to keep the image format to tell domainmgr
	// that we are launching a container as VM.
	if !handler.status.IsContainer() {
		handler.status.ContentFormat = zconfig.Format_PVC
	}
	updateVolumeSizes(handler.log, handler, handler.status)
	return true, nil
}

func (handler *volumeHandlerCSI) CreateVolume() (string, error) {

	createContext := context.Background()

	// we call createCancel to break volume creation process
	// removing of partially created objects must be done inside caller
	createContext, createCancel := context.WithCancel(createContext)

	done := make(chan struct{}, 1)

	defer func() {
		done <- struct{}{}
	}()

	go func() {
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				st := handler.volumeManager.LookupVolumeStatus(handler.status.Key())
				// it disappears in case of deleting of volume config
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

	pvcName := handler.status.GetPVCName()
	pvcSize := handler.status.MaxVolSize

	// We cannot create a PVC with size 0. MaxVolSize could be set to 0 for a DOWNLOADED volume.
	// So use the totalsize of downloaded volume.
	if pvcSize == 0 {
		pvcSize = uint64(handler.status.TotalSize)
	}
	handler.log.Noticef("CreateVolume called for PVC %s size %v", pvcName, pvcSize)

	// Guard against re-creation on reboot: if the PVC already exists (created in a
	// prior boot where VolumeStatus was not persisted as CREATED_VOLUME) the
	// content is normally already in place. The exception is a prior attempt that
	// created the PVC but did not finish the CDI image upload (e.g. the cluster
	// was still coming up): fall through and re-drive the upload against the
	// existing PVC rather than declaring the volume done with no data.
	pvcExists := false
	if found, err := findPVC(pvcName, handler.log); err == nil && found {
		pvcExists = true
		state, uerr := pvcUploadState(pvcName, handler.log)
		if uerr != nil {
			return pvcName, fmt.Errorf("cannot determine upload state of existing PVC %s: %w",
				pvcName, uerr)
		}
		if state == kubeapi.PVCUploadComplete ||
			(state == kubeapi.PVCNoUpload && handler.status.ReferenceName == "") {
			handler.log.Noticef("CreateVolume: PVC %s already exists (upload state %s), skipping creation",
				pvcName, state)
			return pvcName, nil
		}
		// An app activated before the upload was checked may be running on
		// this PVC; writing under it would corrupt the guest's disk.
		users, uerr := pvcUsers(pvcName)
		if uerr != nil {
			return pvcName, fmt.Errorf("cannot determine users of PVC %s: %w", pvcName, uerr)
		}
		if len(users) > 0 {
			return pvcName, fmt.Errorf("PVC %s holds an incomplete upload but is in use by pod(s) %v; not re-driving the upload",
				pvcName, users)
		}
		handler.log.Noticef("CreateVolume: PVC %s exists but upload not complete (upload state %s), re-driving upload",
			pvcName, state)
	}

	repCount, err := kubeapi.GetSupportedReplicaCountForCluster(handler.volumeManager.IsTwoNodeHACluster())
	if err != nil {
		handler.log.Errorf("Can't determine dynamic replica count, defaulting to: %d due to: %v", repCount, err)
	}
	storageClassName := kubeapi.GetStorageClassForReplicaCount(repCount)

	// Reference Name is set for downloaded volumes. virtctl in RolloutImgToPVC can create PVC if not exists
	// so we need not explicitly create the PVC here.
	if handler.status.ReferenceName != "" {

		// If this is an image in container format, then convert it to qcow2
		// Some app images are already in qcow2 format, then just proceed to next step
		// Downloaded volumes are almost always in qcow2 format
		if handler.status.IsContainer() {

			// This is a multistep process.
			// 1) Use container volume handler to Prepare a containerimage rootdir
			// 2) Call CopyImgDirToRawImg to convert the rootdir to a qcow2 file
			// NOTE: This qcow2 will be converted to PVC in later steps.
			// For container images we convert to qcow2 file under /persist/vault/volumes/pvcName.qcow2

			rawImgFile := "/persist/vault/volumes/" + pvcName + ".img"

			chandler := &volumeHandlerContainer{handler.commonVolumeHandler}

			// This lays out container rootfs directory and creates all bootloader files for EVE 'k'.
			imgDirLocation, err := chandler.CreateVolume()

			handler.log.Noticef("After CreateVolume fileloc %s err %v", imgDirLocation, err)

			if err != nil {
				errStr := fmt.Sprintf("Error CreateVolume %s err: %v",
					imgDirLocation, err)
				handler.log.Error(errStr)
				return "", errors.New(errStr)
			}

			err = handler.CopyImgDirToRawImg(createContext, handler.log, imgDirLocation, rawImgFile)
			if err != nil {
				errStr := fmt.Sprintf("Error copying container image to raw image %s err: %v",
					imgDirLocation, err)
				handler.log.Error(errStr)
				return "", errors.New(errStr)
			}

			chandler.status.FileLocation = imgDirLocation
			// If we are here, we converted container image to rawImgFile, no reason to keep the containerdir
			// So delete the container image mount we created as part of CreateVolume() above
			// DestroyVolume() just umounts rootfs and deletes the container directory in /persist/vault/volumes.
			// It does not delete the image, which is what we want.
			imgDirLocation, err = chandler.DestroyVolume()
			if err != nil {
				errStr := fmt.Sprintf("Error DestroyVolume %s err: %v",
					imgDirLocation, err)
				handler.log.Error(errStr)
				return "", errors.New(errStr)
			}

			// Convert to PVC
			pvcerr := kubeapi.RolloutDiskToPVC(createContext, handler.log, pvcExists, rawImgFile, pvcName, false, pvcSize, storageClassName)

			// Since we succeeded or failed to create PVC above, no point in keeping the rawImgFile.
			// Delete it to save space.
			if err = os.RemoveAll(rawImgFile); err != nil {
				errStr := fmt.Sprintf("CreateVolume: exception while deleting: %v. %v", rawImgFile, err)
				handler.log.Error(errStr)
				return pvcName, errors.New(errStr)
			}

			if pvcerr != nil {
				err := fmt.Errorf("Error converting %s to PVC %s: %w",
					rawImgFile, pvcName, pvcerr)
				handler.log.Error(err)
				return pvcName, err
			}
		} else {
			// On a device upgraded from EVE-kvm, prefer the carried-over volume
			// so app-written data survives the conversion instead of being
			// regenerated from the image.
			qcowFile, err := handler.kvmMigratedSourcePath()
			if err != nil {
				handler.log.Error(err)
				return pvcName, err
			}
			if qcowFile != "" {
				handler.log.Noticef("CreateVolume: migrating carried-over EVE-kvm volume %s into PVC %s (preserving app data)",
					qcowFile, pvcName)
			} else {
				qcowFile, err = handler.getVolumeFilePath()
				if err != nil {
					errStr := fmt.Sprintf("Error obtaining file for PVC at volume %s, error=%v",
						pvcName, err)
					handler.log.Error(errStr)
					return pvcName, errors.New(errStr)
				}
			}
			// Convert qcow2 to PVC
			err = kubeapi.RolloutDiskToPVC(createContext, handler.log, pvcExists, qcowFile, pvcName, false, pvcSize, storageClassName)

			if err != nil {
				err = fmt.Errorf("Error converting %s to PVC %s: %w",
					qcowFile, pvcName, err)
				handler.log.Error(err)
				return pvcName, err
			}
		}
	} else if src, err := handler.kvmMigratedSourcePath(); err != nil {
		handler.log.Error(err)
		return pvcName, err
	} else if src != "" {
		// Blank/data volume carried over from EVE-kvm: migrate its bytes into the
		// PVC so the data survives the conversion rather than starting empty.
		handler.log.Noticef("CreateVolume: migrating carried-over EVE-kvm data volume %s into PVC %s (preserving app data)",
			src, pvcName)
		if err := kubeapi.RolloutDiskToPVC(createContext, handler.log, pvcExists, src, pvcName, false, pvcSize, storageClassName); err != nil {
			errStr := fmt.Sprintf("Error converting %s to PVC %s: %v", src, pvcName, err)
			handler.log.Error(errStr)
			return pvcName, errors.New(errStr)
		}
	} else {
		err := kubeapi.CreatePVC(pvcName, pvcSize, handler.log, storageClassName)
		if err != nil {
			err = fmt.Errorf("Error creating PVC %s: %w", pvcName, err)
			handler.log.Error(err)
			return "", err
		}
	}

	handler.log.Functionf("CreateVolume(%s) DONE", pvcName)
	return pvcName, nil
}

// kvmMigratedSourcePath returns the path of a carried-over EVE-kvm app volume
// whose bytes should populate this PVC, or "" if none exists. On an ext4
// /persist it is a file: upgradeconverter relocates the encrypted volumes out of
// the Longhorn-owned VolumeEncryptedDirName into a sibling "<...>/volumes-kvm"
// holding dir (matching the relocate handler's kvmVolumesHoldingDirName), and
// clear volumes stay under VolumeClearDirName. On a ZFS /persist it is the
// device node of a kvm zvol: the encrypted ones sit in the kvm vault the EVE-k
// vault migration parks at KvmParkedSealedDataset, the clear ones stay under
// VolumeClearZFSDataset. It returns an error when such a zvol exists but its
// device node does not, since creating an empty PVC would lose its data.
// Container volumes are rebuilt from the preserved containerd content, so they
// are excluded.
func (handler *volumeHandlerCSI) kvmMigratedSourcePath() (string, error) {
	if handler.status.IsContainer() {
		return "", nil
	}
	base := filepath.Base(handler.status.PathName())
	cand := filepath.Join(types.VolumeClearDirName, base)
	if handler.status.Encrypted {
		cand = filepath.Join(types.VolumeEncryptedDirName+"-kvm", base)
	}
	if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
		return cand, nil
	}
	if !persistIsZFS() {
		return "", nil
	}
	dataset := kvmCarriedZvolDataset(*handler.status)
	if !zvolDatasetExists(handler.log, dataset) {
		return "", nil
	}
	dev := zfs.GetZvolPath(dataset)
	if _, err := os.Stat(dev); err != nil {
		return "", fmt.Errorf("carried-over EVE-kvm zvol %s has no device node: %w", dataset, err)
	}
	return dev, nil
}

// kvmCarriedZvolDataset returns the dataset EVE-kvm kept this volume's zvol in,
// as seen after the EVE-k vault migration parked the kvm vault.
func kvmCarriedZvolDataset(status types.VolumeStatus) string {
	parent := types.VolumeClearZFSDataset
	if status.Encrypted {
		parent = types.KvmParkedVolumeEncryptedZFSDataset
	}
	return parent + "/" + filepath.Base(status.ZVolName())
}

// persistIsZFS and zvolDatasetExists are variables so tests can decide the
// carried-over zvol lookup without a pool.
var (
	persistIsZFS = func() bool {
		return persist.ReadPersistType() == types.PersistZFS
	}
	zvolDatasetExists = zfs.DatasetExist
)

func (handler *volumeHandlerCSI) DestroyVolume() (string, error) {
	pvcName := handler.status.GetPVCName()
	handler.log.Noticef("DestroyVolume called for PVC %s", pvcName)
	// Fault injection: while the marker file exists, fail the destroy to
	// simulate an unreachable owner node at delete time. Fires before the
	// replicated skip so it can exercise the retry loop for replicated volumes
	// too. See kubeapi.VolumeDestroyFaultPath.
	if kubeapi.VolumeDestroyFaultInjected() {
		err := fmt.Errorf("fault-injected DestroyVolume failure for PVC %s", pvcName)
		handler.log.Warnf("DestroyVolume: %v", err)
		return pvcName, err
	}
	// if this is a replicated volume, do not delete PVC on this node.
	if !handler.status.IsReplicated {
		err := kubeapi.DeletePVC(pvcName, handler.log)
		if err != nil {
			// Its OK if not found since PVC might have been deleted already
			if kerr.IsNotFound(err) {
				handler.log.Noticef("PVC %s not found, might have been deleted", pvcName)
				return pvcName, nil
			} else {
				return pvcName, err
			}
		}
	} else {
		// Lets log this to see that PVC delete was skipped because its a replicated PVC.
		handler.log.Noticef("DestroyVolume skip delete PVC %s", pvcName)
	}
	return pvcName, nil
}

// Populate reports whether the PVC for this volume already exists.
// It never returns a non-nil error: all failure cases are treated as
// "not yet created" ((false, nil)) so that handleDeferredVolumeCreate
// routes the volume through the normal create path (PrepareVolume →
// CreateVolume) rather than setting a hard error on VolumeStatus with
// no retry mechanism. Specifically:
//   - Non-replicated, PVC found:            (true,  nil)
//   - Non-replicated, PVC not found (404):  (false, nil)
//   - Non-replicated, any other error:      (false, nil) — transient (kubeconfig
//     unavailable, API server not ready, etc.); CreateVolume guards against
//     double-creation with its own FindPVC check.
//   - Replicated, WaitForPVCReady succeeds: (true,  nil)
//   - Replicated, WaitForPVCReady error:    (false, nil) — loops or returns nil
func (handler *volumeHandlerCSI) Populate() (bool, error) {
	pvcName := handler.status.GetPVCName()
	isReplicated := handler.status.IsReplicated
	// Kubevirt eve volumes have no location on /persist, they are PVCs
	handler.status.FileLocation = pvcName
	// Though we convert container image to PVC, we need to keep the image format to tell domainmgr
	// that we are launching a container as VM.
	if !handler.status.IsContainer() {
		handler.status.ContentFormat = zconfig.Format_PVC
	} else {
		handler.status.ContentFormat = zconfig.Format_CONTAINER
	}
	handler.log.Noticef("Populate called for PVC %s", pvcName)
	// A replicated volume is created on designated node, this node is supposed to be a replica volume.
	// so wait until the replica is created. It could happen that the designated node did not even receive
	// the configuration. This wait can be for long long time.
	if isReplicated {
		for {
			// waitForPVCReady sleeps for 60 secs, so no need to sleep here.
			err := kubeapi.WaitForPVCReady(pvcName, handler.log)
			if err != nil {
				if kerr.IsNotFound(err) {
					handler.log.Noticef("PVC %s not found", pvcName)
					continue
				} else {
					return false, nil
				}
			}
			return true, nil
		}
	} else {
		_, err := findPVC(pvcName, handler.log)
		if err != nil {
			// Its OK if not found since PVC might not be created yet.
			if kerr.IsNotFound(err) {
				handler.log.Noticef("PVC %s not found", pvcName)
				return false, nil
			}
			// Any other error (kubeconfig unavailable, API server not ready, etc.)
			// is transient — return (false, nil) so handleDeferredVolumeCreate
			// routes this through the normal create path (which waits in PrepareVolume)
			// rather than setting a hard error on VolumeStatus with no retry.
			handler.log.Noticef("Populate: FindPVC(%s) transient error, treating as not-yet-created: %v", pvcName, err)
			return false, nil
		}
		// A reboot during the CDI upload leaves a PVC holding part of the
		// image. Adopting it would hand the app a volume with missing data,
		// so leave it to the create path, which re-drives the upload.
		state, err := pvcUploadState(pvcName, handler.log)
		if err != nil {
			handler.log.Noticef("Populate: PVC %s upload state unknown, treating as not-yet-created: %v", pvcName, err)
			return false, nil
		}
		handler.log.Noticef("Populate: PVC %s upload state %s", pvcName, state)
		if state == kubeapi.PVCUploadIncomplete {
			return false, nil
		}
	}
	return true, nil
}

// Copied from zvolhandler.go
func (handler *volumeHandlerCSI) getVolumeFilePath() (string, error) {
	puller := registry.Puller{
		Image: handler.status.ReferenceName,
	}
	ctrdCtx, done := handler.volumeManager.GetCasClient().CtrNewUserServicesCtx()
	defer done()

	resolver, err := handler.volumeManager.GetCasClient().Resolver(ctrdCtx)
	if err != nil {
		errStr := fmt.Sprintf("error getting CAS resolver: %v", err)
		handler.log.Error(errStr)
		return "", errors.New(errStr)
	}
	pathToFile := ""
	_, i, err := puller.Config(true, os.Stderr, resolver)
	if err != nil {
		errStr := fmt.Sprintf("error Config for ref %s: %v", handler.status.ReferenceName, err)
		handler.log.Error(errStr)
		return "", errors.New(errStr)
	}
	if len(i.RootFS.DiffIDs) > 0 {
		// FIXME we expects root in the first layer for now
		b := i.RootFS.DiffIDs[0]
		// FIXME we need the proper way to extract file from content dir of containerd
		pathToFile = filepath.Join(types.ContainerdContentDir, "blobs", b.Algorithm().String(), b.Encoded())
	}

	if pathToFile == "" {
		errStr := fmt.Sprintf("no blobs to convert found for ref %s", handler.status.ReferenceName)
		handler.log.Error(errStr)
		return "", errors.New(errStr)
	}
	return pathToFile, nil
}

// Creates a dest qcow2 file from the srcLocation
func (handler *volumeHandlerCSI) CopyImgDirToRawImg(ctx context.Context, log *base.LogObject, srcLocation string, destFile string) error {

	tmpRawFile := destFile + ".raw"
	removeFiles := func() {
		for _, f := range []string{destFile, tmpRawFile} {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				log.Warnf("CopyImgDirToRawImg: failed to remove %s: %v", f, err)
			}
		}
	}
	// Leftovers of an interrupted build: a cancelled context SIGKILLs the
	// script, so its own cleanup does not run.
	removeFiles()

	args := []string{srcLocation, destFile, tmpRawFile}

	log.Noticef("%s args %v", imageToQcowScript, args)

	output, err := base.Exec(log, imageToQcowScript, args...).WithContext(ctx).WithUnlimitedTimeout(120 * time.Hour).CombinedOutput()

	if err != nil {
		removeFiles()
		return fmt.Errorf("CopyImgDirToRawImg: Failed to create raw image file  %s: %w", output, err)
	}

	return nil
}

func (handler *volumeHandlerCSI) CreateSnapshot(string) (interface{}, time.Time, error) {
	//TODO implement me
	errStr := fmt.Sprintf("CreateSnapshot not implemented for CSI")
	handler.log.Error(errStr)
	err := errors.New(errStr)
	timeCreated := time.Time{}
	return "", timeCreated, err
}

func (handler *volumeHandlerCSI) RollbackToSnapshot(snapshotMeta interface{}) error {
	//TODO implement me
	errStr := fmt.Sprintf("RollbackToSnapshot not implemented for CSI")
	handler.log.Error(errStr)
	err := errors.New(errStr)
	return err
}

func (handler *volumeHandlerCSI) DeleteSnapshot(snapshotMeta interface{}) error {
	//TODO implement me
	errStr := fmt.Sprintf("DeleteSnapshot not implemented for CSI")
	handler.log.Error(errStr)
	err := errors.New(errStr)
	return err
}

func (handler *volumeHandlerCSI) GetAllDataSets() ([]types.ImgInfo, error) {
	errStr := fmt.Sprintf("GetAllDataSets not implemented for container volumes")
	handler.log.Error(errStr)
	return nil, errors.New(errStr)
}
