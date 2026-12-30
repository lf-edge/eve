// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumehandlers

import (
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/cas"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
)

// VolumeHandler implements processing of different volumes types
type VolumeHandler interface {
	// PrepareVolume handles preparation process
	PrepareVolume() error
	// HandlePrepared handles preparation done
	HandlePrepared() (bool, error)
	// CreateVolume handles creation process
	CreateVolume() (string, error)
	// HandleCreated handles creation done
	HandleCreated() (bool, error)
	// DestroyVolume handles destroy process
	DestroyVolume() (string, error)
	// Populate fills VolumeStatus with the information from previously created volume
	Populate() (bool, error)
	// GetVolumeDetails returns ActualSize, VirtualSize, Format, DirtyFlag and possible error
	GetVolumeDetails() (uint64, uint64, string, bool, error)
	// UsageFromStatus returns calculated usage of volume
	// with current options of VolumeStatus
	// to be used in storage usage calculation
	UsageFromStatus() uint64
	// CreateSnapshot handles snapshot creation process, returns snapshot metadata
	CreateSnapshot(snapshotID string) (interface{}, time.Time, error)
	// RollbackToSnapshot handles rollback process
	RollbackToSnapshot(snapshotMeta interface{}) error
	// DeleteSnapshot handles snapshot deletion
	DeleteSnapshot(snapshotMeta interface{}) error
	// GetAllDataSets returns any ZFS datasets
	GetAllDataSets() ([]types.ImgInfo, error)
}

// VolumeMgr is an interface to obtain information required for volume processing
type VolumeMgr interface {
	LookupVolumeConfig(key string) *types.VolumeConfig
	LookupVolumeStatus(key string) *types.VolumeStatus
	LookupContentTreeStatus(key string) *types.ContentTreeStatus
	LookupBlobStatus(blobSha string) *types.BlobStatus
	LookupZVolStatusByDataset(dataset string) *types.ZVolStatus
	GetCapabilities() *types.Capabilities
	GetCasClient() cas.CAS
	// GetNodeName returns this device's Kubernetes node name (EVE-k), derived from
	// EdgeNodeInfo.DeviceName. Empty off EVE-k.
	GetNodeName() string
	// IsTwoNodeHACluster reports whether this node belongs to a 2-physical-node
	// cluster backed by a lightweight etcd-only witness (EdgeNodeClusterConfig.WitnessIP
	// != nil). With only two nodes able to host a Longhorn replica, callers use this to
	// cap the replica count at 2 instead of the usual 3.
	IsTwoNodeHACluster() bool
	// GetKubeComponentsGate returns the gate on kube-init's component
	// update pass. Nil, which is always ready, off EVE-k.
	GetKubeComponentsGate() *kubeapi.KubeComponentsGate
}

func useVhost(log *base.LogObject, volumeManager VolumeMgr) bool {
	caps := volumeManager.GetCapabilities()
	if caps == nil {
		log.Error("no capabilities info")
		return false
	}
	return caps.UseVHost
}

// GetVolumeHandler returns handler based on provided status
func GetVolumeHandler(log *base.LogObject, volumeManager VolumeMgr, status *types.VolumeStatus) VolumeHandler {
	common := commonVolumeHandler{volumeManager: volumeManager, status: status, log: log}

	if base.IsHVTypeKube() {
		return NewCSIHandler(common, false) // EVE 'k' does not support vhost yet
	}
	if status.IsContainer() {
		return &volumeHandlerContainer{common}
	}
	if status.UseZVolDisk(persist.ReadPersistType()) {
		return &volumeHandlerZVol{commonVolumeHandler: common, useVHost: useVhost(log, volumeManager)}
	}
	return &volumeHandlerFile{commonVolumeHandler: common}
}

// GetZFSVolumeHandler returns a ZFS handler (if /persist is ZFS)
func GetZFSVolumeHandler(log *base.LogObject, volumeManager VolumeMgr) VolumeHandler {
	if persist.ReadPersistType() == types.PersistZFS {
		common := commonVolumeHandler{volumeManager: volumeManager, log: log}
		return &volumeHandlerZVol{commonVolumeHandler: common,
			useVHost: useVhost(log, volumeManager)}
	}
	return nil
}

func updateVolumeSizes(log *base.LogObject, handler VolumeHandler, status *types.VolumeStatus) {
	if status.MaxVolSize == 0 {
		_, maxVolSize, _, _, err := handler.GetVolumeDetails()
		if err != nil {
			log.Error(err)
		} else if maxVolSize != status.MaxVolSize {
			log.Functionf("updateVolumeSizes: MaxVolSize update from  %d to %d for %s",
				status.MaxVolSize, maxVolSize,
				status.FileLocation)
			status.MaxVolSize = maxVolSize
		}
	}
}
