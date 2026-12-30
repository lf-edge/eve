// Copyright (c) 2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/go-cmp/cmp"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/base"
	uuid "github.com/satori/go.uuid"
)

// VolumeConfig specifies the needed information for volumes
type VolumeConfig struct {
	VolumeID                uuid.UUID
	ContentID               uuid.UUID
	VolumeContentOriginType zconfig.VolumeContentOriginType
	MaxVolSize              uint64
	ReadOnly                bool
	GenerationCounter       int64
	LocalGenerationCounter  int64
	Encrypted               bool
	DisplayName             string
	HasNoAppReferences      bool
	Target                  zconfig.Target
	CustomMeta              string
	// This is a replicated volume
	IsReplicated bool
	// This volume is container image for native container.
	// We will find out from NOHYPER flag in appinstanceconfig
	IsNativeContainer bool
	// DesignatedNodeUUID is the device UUID of the owning app's actual
	// designated node, cross-referenced from AppInstanceConfig via the
	// owning app's VolumeRefList -- IsReplicated only says "not me", not
	// who. Needed to ask whether a peer may act as backup DNID for this
	// volume while that node is down.
	DesignatedNodeUUID string
	// AffinityType mirrors AppInstanceConfig.AffinityType for the same
	// reason IsCurrentlyBackupDNID excludes Required-affinity apps from
	// activation: a Required-affinity app can never run anywhere but its
	// designated node, so backup-DNID eligibility must exclude it here
	// too. If more than one app references this volume with different
	// affinity, treat it as Required if any of them are.
	AffinityType Affinity
}

// Key is volume UUID which will be unique
func (config VolumeConfig) Key() string {
	return fmt.Sprintf("%s#%d", config.VolumeID.String(),
		config.GenerationCounter+config.LocalGenerationCounter)
}

// GetPVCName : returns the kubernetes(longhorn) PVC name for this volume.
// Must produce the same name as VolumeStatus.GetPVCName() for the same volume
// and generation; callers rely on the generation being embedded in the name so
// that a lookup by name can only ever match this exact generation.
func (config VolumeConfig) GetPVCName() string {
	return fmt.Sprintf("%s-pvc-%d", config.VolumeID.String(),
		config.GenerationCounter+config.LocalGenerationCounter)
}

// LogCreate :
func (config VolumeConfig) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeConfigLogType, config.DisplayName,
		config.VolumeID, config.LogKey())
	if logObject == nil {
		return
	}
	logObject.CloneAndAddField("content-id", config.ContentID).
		AddField("max-vol-size-int64", config.MaxVolSize).
		AddField("generation-counter-int64", config.GenerationCounter).
		AddField("local-generation-counter-int64", config.LocalGenerationCounter).
		Noticef("Volume config create")
}

// LogModify :
func (config VolumeConfig) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeConfigLogType, config.DisplayName,
		config.VolumeID, config.LogKey())

	oldConfig, ok := old.(VolumeConfig)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeConfig type")
	}
	if oldConfig.ContentID != config.ContentID ||
		oldConfig.MaxVolSize != config.MaxVolSize {

		logObject.CloneAndAddField("content-id", config.ContentID).
			AddField("max-vol-size-int64", config.MaxVolSize).
			AddField("old-content-id", oldConfig.ContentID).
			AddField("old-max-vol-size-int64", oldConfig.MaxVolSize).
			Noticef("Volume config modify")
	} else {
		// XXX remove?
		logObject.CloneAndAddField("diff", cmp.Diff(oldConfig, config)).
			Noticef("Volume config modify other change")
	}
}

// LogDelete :
func (config VolumeConfig) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeConfigLogType, config.DisplayName,
		config.VolumeID, config.LogKey())
	logObject.CloneAndAddField("content-id", config.ContentID).
		AddField("max-vol-size-int64", config.MaxVolSize).
		AddField("generation-counter-int64", config.GenerationCounter).
		AddField("local-generation-counter-int64", config.LocalGenerationCounter).
		Noticef("Volume config delete")

	base.DeleteLogObject(logBase, config.LogKey())
}

// LogKey :
func (config VolumeConfig) LogKey() string {
	return string(base.VolumeConfigLogType) + "-" + config.Key()
}

// volumeSubState is type for defining additional statuses for VolumeStatus
type volumeSubState uint8

// Enum of volumeSubState variants
const (
	VolumeSubStateInitial volumeSubState = iota
	VolumeSubStatePreparing
	VolumeSubStatePrepareDone
	VolumeSubStateCreated
	VolumeSubStateDeleting
)

// VolumeStatus is response from volumemgr about status of volumes
type VolumeStatus struct {
	VolumeID                uuid.UUID
	ContentID               uuid.UUID
	VolumeContentOriginType zconfig.VolumeContentOriginType
	MaxVolSize              uint64
	ReadOnly                bool
	GenerationCounter       int64
	LocalGenerationCounter  int64
	Encrypted               bool
	DisplayName             string
	State                   SwState
	SubState                volumeSubState
	RefCount                uint
	LastRefCountChangeTime  time.Time
	Progress                uint   // In percent i.e., 0-100
	TotalSize               int64  // expected size as reported by the downloader, if any
	CurrentSize             int64  // current total downloaded size as reported by the downloader
	FileLocation            string // Location of filestystem
	CreateTime              time.Time
	ContentFormat           zconfig.Format
	LastUse                 time.Time
	PreReboot               bool // Was volume last use prior to device reboot?
	ReferenceName           string
	WWN                     string
	Target                  zconfig.Target
	CustomMeta              string

	// Is this a replicated volume
	IsReplicated bool
	// Is this volume actually a container image for native container deployment
	// We find that info from NOHYPER flag set in appinstance.
	IsNativeContainer bool

	// ClusterStorageTransientErr is set when the current volume-create Error came
	// from the EVE-k cluster storage stack (Longhorn/CDI/k8s API) while it was
	// still coming up, and is therefore worth retrying once it is ready. Set from
	// the typed kubeapi verdict when the error is recorded; false on other HVs.
	ClusterStorageTransientErr bool

	// ClusterStorageRetryCount counts how many times retryFailedClusterVolumeCreate
	// has re-driven this volume after a transient cluster-storage failure. It bounds
	// the retry so an un-typeable or misclassified failure cannot loop forever;
	// reset to 0 when the volume-create succeeds.
	ClusterStorageRetryCount int

	ErrorAndTimeWithSource
}

// Key is volume UUID which will be unique
func (status VolumeStatus) Key() string {
	return fmt.Sprintf("%s#%d", status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter)
}

// IsContainer will return true if content tree attached
// to the volume is of container type
func (status VolumeStatus) IsContainer() bool {
	return status.ContentFormat == zconfig.Format_CONTAINER
}

// PathName returns the path of the volume
func (status VolumeStatus) PathName() string {
	baseDir := VolumeClearDirName
	if status.Encrypted {
		baseDir = VolumeEncryptedDirName
	}
	return fmt.Sprintf("%s/%s#%d.%s", baseDir, status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter,
		strings.ToLower(status.ContentFormat.String()))
}

// GetPVCName : returns the volume name for kubernetes(longhorn)
// Kubernetes does not allow special characters like '#' in the object names.
// so we need to generate a PVC name.
func (status VolumeStatus) GetPVCName() string {
	return fmt.Sprintf("%s-pvc-%d", status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter)

}

// LogCreate :
func (status VolumeStatus) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())
	if logObject == nil {
		return
	}
	logObject.CloneAndAddField("content-id", status.ContentID).
		AddField("max-vol-size-int64", status.MaxVolSize).
		AddField("state", status.State.String()).
		AddField("progress-int64", status.Progress).
		AddField("refcount-int64", status.RefCount).
		AddField("filelocation", status.FileLocation).
		Noticef("Volume status create")
}

// LogModify :
func (status VolumeStatus) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())

	oldStatus, ok := old.(VolumeStatus)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeStatus type")
	}
	if oldStatus.ContentID != status.ContentID ||
		oldStatus.MaxVolSize != status.MaxVolSize ||
		oldStatus.State != status.State ||
		oldStatus.Progress != status.Progress ||
		oldStatus.RefCount != status.RefCount ||
		oldStatus.FileLocation != status.FileLocation {

		logObject.CloneAndAddField("content-id", status.ContentID).
			AddField("max-vol-size-int64", status.MaxVolSize).
			AddField("state", status.State.String()).
			AddField("progress-int64", status.Progress).
			AddField("refcount-int64", status.RefCount).
			AddField("filelocation", status.FileLocation).
			AddField("old-content-id", oldStatus.ContentID).
			AddField("old-max-vol-size-int64", oldStatus.MaxVolSize).
			AddField("old-state", oldStatus.State.String()).
			AddField("old-progress-int64", oldStatus.Progress).
			AddField("old-refcount-int64", oldStatus.RefCount).
			AddField("old-filelocation", oldStatus.FileLocation).
			Noticef("Volume status modify")
	} else {
		// XXX remove?
		logObject.CloneAndAddField("diff", cmp.Diff(oldStatus, status)).
			Noticef("Volume status modify other change")
	}
}

// LogDelete :
func (status VolumeStatus) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())
	logObject.CloneAndAddField("content-id", status.ContentID).
		AddField("max-vol-size-int64", status.MaxVolSize).
		AddField("state", status.State.String()).
		AddField("progress-int64", status.Progress).
		AddField("refcount-int64", status.RefCount).
		AddField("filelocation", status.FileLocation).
		Noticef("Volume status delete")

	base.DeleteLogObject(logBase, status.LogKey())
}

// LogKey :
func (status VolumeStatus) LogKey() string {
	return string(base.VolumeStatusLogType) + "-" + status.Key()
}

// VolumesSnapshotState is what volumemgr does with a snapshot. Creating,
// RollingBack and Deleting are left when the action has worked. If it fails,
// the snapshot stays in that state with the error of the status set.
type VolumesSnapshotState uint8

// The zero value is not a state: it is what the record of a version that did
// not keep the state has.
const (
	// VolumesSnapshotStateCreating is the state from the request to create
	// the snapshot, which includes waiting for a worker
	VolumesSnapshotStateCreating VolumesSnapshotState = iota + 1
	// VolumesSnapshotStateCreated is the state of a snapshot that all its
	// volumes have and that nothing is being done to
	VolumesSnapshotStateCreated
	// VolumesSnapshotStateRollingBack is the state from the request to roll
	// back to the snapshot
	VolumesSnapshotStateRollingBack
	// VolumesSnapshotStateDeleting is the state from the request to delete
	// the snapshot. It is not left any more.
	VolumesSnapshotStateDeleting
)

func (state VolumesSnapshotState) String() string {
	switch state {
	case VolumesSnapshotStateCreating:
		return "Creating"
	case VolumesSnapshotStateCreated:
		return "Created"
	case VolumesSnapshotStateRollingBack:
		return "RollingBack"
	case VolumesSnapshotStateDeleting:
		return "Deleting"
	default:
		return "Unspecified"
	}
}

// VolumesSnapshotConfig is what zedmanager wants of a snapshot. Its presence
// says that the snapshot is to exist: volumemgr creates a snapshot that has a
// config and no status, and deletes one that has a status and no config.
type VolumesSnapshotConfig struct {
	// SnapshotID is the ID of the snapshot
	SnapshotID string
	// VolumeIDs is a list of volumes to snapshot
	VolumeIDs []uuid.UUID
	// AppUUID used as a backlink to the app
	AppUUID uuid.UUID
	// RollbackCount asks for a rollback to the snapshot when it is higher
	// than the RollbackCount of the status
	RollbackCount int
	// SnapshotType and ConfigVersion describe the snapshot: what triggered
	// it, and the version of the app config it keeps.
	SnapshotType  SnapshotType
	ConfigVersion UUIDandVersion
}

// Key returns unique key for the snapshot
func (config VolumesSnapshotConfig) Key() string {
	return config.SnapshotID
}

// VolumesSnapshotStatus is what volumemgr reports of a snapshot to zedmanager.
// It is also what volumemgr saves as the record of the snapshot.
type VolumesSnapshotStatus struct {
	// SnapshotID is the ID of the snapshot, critical field
	SnapshotID string `mandatory:"true"`
	// Metadata is a map of volumeID to metadata, depending on the volume type. Critical field.
	VolumeSnapshotMeta map[string]interface{} `mandatory:"true"`
	// TimeCreated is the time the snapshot was created, reported by FS-specific code
	TimeCreated time.Time
	// AppUUID used as a backlink to the app, critical field
	AppUUID uuid.UUID `mandatory:"true"`
	// State is what volumemgr does with the snapshot
	State VolumesSnapshotState
	// RollbackCount is the RollbackCount of the last rollback to the
	// snapshot that volumemgr took up. That rollback is over when the state
	// is Created again, and has failed when the error is set.
	RollbackCount int
	// RollbackCountKnown is not set for the record of a version that did not
	// keep RollbackCount. Whether the app was rolled back to that snapshot
	// cannot be told then.
	RollbackCountKnown bool
	// Verifying is set after a boot for a snapshot whose action had failed
	// before it, until volumemgr has checked the images of its volumes: the
	// errors of the volumes are not kept across a reboot.
	Verifying bool
	// Consistency tells in what condition the creation found the volumes
	Consistency SnapshotConsistency
	// ErrorAndTimeWithSource has the error of the action that the state
	// names, if it failed
	ErrorAndTimeWithSource
}

// Key returns unique key for the snapshot
func (status VolumesSnapshotStatus) Key() string {
	return status.SnapshotID
}

// SnapshotConsistency tells in what condition the volumes of an app were
// when their snapshot was created.
type SnapshotConsistency uint8

const (
	// SnapshotConsistencyUnknown is that of a record which does not say
	SnapshotConsistencyUnknown SnapshotConsistency = iota
	// SnapshotConsistencyOffline means the app was down
	SnapshotConsistencyOffline
	// SnapshotConsistencyFrozen means the app ran and its guest had frozen
	// its filesystems
	SnapshotConsistencyFrozen
	// SnapshotConsistencyCrash is a crash-consistent snapshot: the app ran
	// and its guest was not frozen, so the volumes are as a power cut would
	// leave them
	SnapshotConsistencyCrash
)

// GuestFrozenStatus is published by volumemgr for an app whose guest may have
// its filesystems frozen: it was frozen for a snapshot and could not be seen
// thawed afterwards. zedmanager restarts the app for it. It goes away when
// the guest is gone.
type GuestFrozenStatus struct {
	AppUUID uuid.UUID
	ErrorDescription
}

// Key returns the UUID of the app
func (status GuestFrozenStatus) Key() string {
	return status.AppUUID.String()
}

// Busy reports whether volumemgr works on the snapshot or is about to.
func (status VolumesSnapshotStatus) Busy() bool {
	switch status.State {
	case VolumesSnapshotStateCreating, VolumesSnapshotStateRollingBack, VolumesSnapshotStateDeleting:
		return !status.HasError() || status.Verifying
	default:
		return false
	}
}

// VolumeRefConfig : Used for communication from zedagent to volumemgr, contains info from AppInstanceConfig
type VolumeRefConfig struct {
	// this part shows the link between the volume and the app
	VolumeID               uuid.UUID
	GenerationCounter      int64
	LocalGenerationCounter int64
	AppUUID                uuid.UUID

	// this information comes from AppInstanceConfig and remains constant
	MountDir string

	// this part is for communication between zedmanager and volumemgr (set by zedmanager)
	VerifyOnly bool // controls whether the volumemgr should only download and verify the volume (true) or also create it (false)
}

// Key : VolumeRefConfig unique key (used to uniquely identify the current struct, mostly for pubsub) - the same as for the corresponding VolumeRefStatus
func (config VolumeRefConfig) Key() string {
	return fmt.Sprintf("%s#%d#%s", config.VolumeID.String(),
		config.GenerationCounter+config.LocalGenerationCounter, config.AppUUID.String())
}

// VolumeKey : Unique key of volume referenced in VolumeRefConfig (used to uniquely identify the volume, attached to the app instance)
func (config VolumeRefConfig) VolumeKey() string {
	return fmt.Sprintf("%s#%d", config.VolumeID.String(),
		config.GenerationCounter+config.LocalGenerationCounter)
}

// GetPVCName : the kubernetes(longhorn) PVC name of the referenced volume.
// Must agree with VolumeStatus.GetPVCName, since both name the same object.
func (config VolumeRefConfig) GetPVCName() string {
	return fmt.Sprintf("%s-pvc-%d", config.VolumeID.String(),
		config.GenerationCounter+config.LocalGenerationCounter)
}

// LogCreate :
func (config VolumeRefConfig) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeRefConfigLogType, "",
		config.VolumeID, config.LogKey())
	if logObject == nil {
		return
	}
	logObject.CloneAndAddField("generation-counter-int64", config.GenerationCounter).
		AddField("local-generation-counter-int64", config.LocalGenerationCounter).
		Noticef("Volume ref config create")
}

// LogModify :
func (config VolumeRefConfig) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeRefConfigLogType, "",
		config.VolumeID, config.LogKey())

	oldConfig, ok := old.(VolumeRefConfig)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeRefConfig type")
	}
	// XXX remove?
	logObject.CloneAndAddField("diff", cmp.Diff(oldConfig, config)).
		Noticef("Volume ref config modify other change")
}

// LogDelete :
func (config VolumeRefConfig) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeRefConfigLogType, "",
		config.VolumeID, config.LogKey())
	logObject.Noticef("Volume ref config delete")

	base.DeleteLogObject(logBase, config.LogKey())
}

// LogKey :
func (config VolumeRefConfig) LogKey() string {
	return string(base.VolumeRefConfigLogType) + "-" + config.Key()
}

// VolumeRefStatus : Reference to a Volume specified separately in the API
// If a volume is purged (re-created from scratch) it will either have a new
// UUID or a new generationCount
type VolumeRefStatus struct {
	VolumeID               uuid.UUID
	GenerationCounter      int64
	LocalGenerationCounter int64
	AppUUID                uuid.UUID
	State                  SwState
	ActiveFileLocation     string
	ContentFormat          zconfig.Format
	ReadOnly               bool
	DisplayName            string
	MaxVolSize             uint64
	PendingAdd             bool // Flag to identify whether volume ref config published or not
	WWN                    string
	VerifyOnly             bool
	Target                 zconfig.Target
	CustomMeta             string
	ReferenceName          string

	ErrorAndTimeWithSource
}

// Key : VolumeRefStatus unique key (used to uniquely identify the current struct, mostly for pubsub) - the same as for the corresponding VolumeRefConfig
func (status VolumeRefStatus) Key() string {
	return fmt.Sprintf("%s#%d#%s", status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter, status.AppUUID.String())
}

// VolumeKey : Unique key of volume referenced in VolumeRefStatus (used to uniquely identify the volume, attached to the app instance)
func (status VolumeRefStatus) VolumeKey() string {
	return fmt.Sprintf("%s#%d", status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter)
}

// IsContainer will return true if content tree attached
// to the volume ref is of container type
func (status VolumeRefStatus) IsContainer() bool {
	return status.ContentFormat == zconfig.Format_CONTAINER
}

// LogCreate :
func (status VolumeRefStatus) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeRefStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())
	if logObject == nil {
		return
	}
	logObject.CloneAndAddField("generation-counter-int64", status.GenerationCounter).
		AddField("local-generation-counter-int64", status.LocalGenerationCounter).
		AddField("state", status.State.String()).
		AddField("filelocation", status.ActiveFileLocation).
		AddField("content-format", status.ContentFormat).
		AddField("read-only-bool", status.ReadOnly).
		AddField("displayname", status.DisplayName).
		AddField("max-vol-size-int64", status.MaxVolSize).
		AddField("pending-add-bool", status.PendingAdd).
		Noticef("Volume ref status create")
}

// LogModify :
func (status VolumeRefStatus) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeRefStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())

	oldStatus, ok := old.(VolumeRefStatus)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeRefStatus type")
	}
	if oldStatus.State != status.State ||
		oldStatus.ActiveFileLocation != status.ActiveFileLocation ||
		oldStatus.ContentFormat != status.ContentFormat ||
		oldStatus.ReadOnly != status.ReadOnly ||
		oldStatus.DisplayName != status.DisplayName ||
		oldStatus.MaxVolSize != status.MaxVolSize ||
		oldStatus.PendingAdd != status.PendingAdd {

		logObject.CloneAndAddField("state", status.State.String()).
			AddField("filelocation", status.ActiveFileLocation).
			AddField("content-format", status.ContentFormat).
			AddField("read-only-bool", status.ReadOnly).
			AddField("displayname", status.DisplayName).
			AddField("max-vol-size-int64", status.MaxVolSize).
			AddField("pending-add-bool", status.PendingAdd).
			AddField("old-state", oldStatus.State.String()).
			AddField("old-filelocation", oldStatus.ActiveFileLocation).
			AddField("content-format", oldStatus.ContentFormat).
			AddField("read-only-bool", oldStatus.ReadOnly).
			AddField("displayname", oldStatus.DisplayName).
			AddField("old-max-vol-size-int64", oldStatus.MaxVolSize).
			AddField("Pending-add-bool", oldStatus.PendingAdd).
			Noticef("Volume ref status modify")
	}
}

// LogDelete :
func (status VolumeRefStatus) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeRefStatusLogType, status.DisplayName,
		status.VolumeID, status.LogKey())
	logObject.CloneAndAddField("generation-counter-int64", status.GenerationCounter).
		AddField("local-generation-counter-int64", status.LocalGenerationCounter).
		AddField("state", status.State.String()).
		AddField("filelocation", status.ActiveFileLocation).
		AddField("content-format", status.ContentFormat).
		AddField("read-only-bool", status.ReadOnly).
		AddField("displayname", status.DisplayName).
		AddField("max-vol-size-int64", status.MaxVolSize).
		AddField("pending-add-bool", status.PendingAdd).
		Noticef("Volume ref status delete")

	base.DeleteLogObject(logBase, status.LogKey())
}

// LogKey :
func (status VolumeRefStatus) LogKey() string {
	return string(base.VolumeRefStatusLogType) + "-" + status.Key()
}

// VolumeCreatePending is temporary store for volumes that are creating
// After successful creating operation we should delete this object
type VolumeCreatePending struct {
	VolumeID               uuid.UUID
	GenerationCounter      int64
	LocalGenerationCounter int64
	ContentFormat          zconfig.Format
	Encrypted              bool
}

// Key : VolumeCreatePending unique key
func (status VolumeCreatePending) Key() string {
	return fmt.Sprintf("%s#%d", status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter)
}

// LogKey :
func (status VolumeCreatePending) LogKey() string {
	return string(base.VolumeCreatePendingLogType) + "-" + status.Key()
}

// PathName returns the path of the volume
func (status VolumeCreatePending) PathName() string {
	baseDir := VolumeClearDirName
	if status.Encrypted {
		baseDir = VolumeEncryptedDirName
	}
	return fmt.Sprintf("%s/%s#%d.%s", baseDir, status.VolumeID.String(),
		status.GenerationCounter+status.LocalGenerationCounter,
		strings.ToLower(status.ContentFormat.String()))
}

// IsContainer will return true if content tree attached
// to the volume is of container type
func (status VolumeCreatePending) IsContainer() bool {
	return status.ContentFormat == zconfig.Format_CONTAINER
}

// VolumeCreatePendingFromVolumeStatus returns VolumeCreatePending for provided VolumeStatus
func VolumeCreatePendingFromVolumeStatus(status VolumeStatus) VolumeCreatePending {
	return VolumeCreatePending{
		VolumeID:               status.VolumeID,
		GenerationCounter:      status.GenerationCounter,
		LocalGenerationCounter: status.LocalGenerationCounter,
		ContentFormat:          status.ContentFormat,
		Encrypted:              status.Encrypted,
	}
}

// LogCreate :
func (status VolumeCreatePending) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeCreatePendingLogType, "",
		status.VolumeID, status.LogKey())
	if logObject == nil {
		return
	}
	logObject.CloneAndAddField("generation-counter-int64", status.GenerationCounter).
		AddField("local-generation-counter-int64", status.LocalGenerationCounter).
		AddField("content-format", status.ContentFormat).
		AddField("encrypted", status.Encrypted).
		Noticef("Volume create pending create")
}

// LogModify :
func (status VolumeCreatePending) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeCreatePendingLogType, "",
		status.VolumeID, status.LogKey())

	oldStatus, ok := old.(VolumeCreatePending)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeCreatePending type")
	}
	if oldStatus.GenerationCounter != status.GenerationCounter ||
		oldStatus.LocalGenerationCounter != status.LocalGenerationCounter ||
		oldStatus.ContentFormat != status.ContentFormat ||
		oldStatus.Encrypted != status.Encrypted {

		logObject.CloneAndAddField("generation-counter-int64", status.GenerationCounter).
			AddField("local-generation-counter-int64", status.LocalGenerationCounter).
			AddField("content-format", status.ContentFormat).
			AddField("encrypted", status.Encrypted).
			AddField("old-generation-counter-int64", oldStatus.GenerationCounter).
			AddField("old-local-generation-counter-int64", oldStatus.LocalGenerationCounter).
			AddField("old-content-format", oldStatus.ContentFormat).
			AddField("old-encrypted", oldStatus.Encrypted).
			Noticef("Volume create pending modify")
	}
}

// LogDelete :
func (status VolumeCreatePending) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeCreatePendingLogType, "",
		status.VolumeID, status.LogKey())
	logObject.CloneAndAddField("generation-counter-int64", status.GenerationCounter).
		AddField("local-generation-counter-int64", status.LocalGenerationCounter).
		AddField("content-format", status.ContentFormat).
		AddField("encrypted", status.Encrypted).
		Noticef("Volume create pending delete")

	base.DeleteLogObject(logBase, status.LogKey())
}

// VolumeMgrStatus :
type VolumeMgrStatus struct {
	Name string
	// Initialized is true when app volumes can be created, that is when
	// StorageState is StorageStateReady.
	Initialized  bool
	StorageState StorageState
	// UnmetCondition names the readiness gate still outstanding when
	// Initialized is false, e.g. "longhorn not ready: longhorn missing
	// daemonset:engine-image". Empty when Initialized is true. Informational:
	// it exists so an operator can tell a converging cluster from a stuck one
	// without correlating agent logs.
	UnmetCondition string
	RemainingSpace uint64 // In bytes. Takes into account "reserved" for dom0
	// AdmissionRemainingSpace is what new volumes and content trees are
	// admitted against, in bytes. It differs from RemainingSpace (used for
	// the MaintenanceMode decision) only by the blocks of a vault trim that
	// RemainingSpace does not count as EVE overhead. Informational.
	AdmissionRemainingSpace uint64
	// TrimmableSpace estimates, in bytes, the blocks the vault filesystem
	// has freed that a vault trim would release. 0 unless EVE-k on ZFS.
	// Informational.
	TrimmableSpace uint64
	// ZFSPoolAvailable is the free space of the ZFS pool, in bytes, limiting
	// how much of TrimmableSpace RemainingSpace gives back. 0 when
	// TrimmableSpace is 0, since it is not looked up then. Informational.
	ZFSPoolAvailable uint64
}

// StorageState is what VolumeMgrStatus reports about the storage app volumes
// are created on.
type StorageState uint8

const (
	// StorageStateUnknown is the zero value: no verdict published yet.
	StorageStateUnknown StorageState = iota
	// StorageStateReady means app volumes can be created.
	StorageStateReady
	// StorageStateNotReady means an EVE-k node's cluster storage is not
	// usable yet, or the wait for it gave up. UnmetCondition names the gate.
	StorageStateNotReady
	// StorageStateNotHosted means the node holds no cluster storage by
	// design: Longhorn is kept off it, as on a cluster's tie-breaker, and no
	// app volume is placed there.
	StorageStateNotHosted
)

// Key :
func (status VolumeMgrStatus) Key() string {
	return status.Name
}

// LogCreate :
func (status VolumeMgrStatus) LogCreate(logBase *base.LogObject) {
	logObject := base.NewLogObject(logBase, base.VolumeMgrStatusLogType, status.Name,
		nilUUID, status.LogKey())
	if logObject == nil {
		return
	}
	logObject.Noticef("Zedagent status create")
}

// LogModify :
func (status VolumeMgrStatus) LogModify(logBase *base.LogObject, old interface{}) {
	logObject := base.EnsureLogObject(logBase, base.VolumeMgrStatusLogType, status.Name,
		nilUUID, status.LogKey())

	oldStatus, ok := old.(VolumeMgrStatus)
	if !ok {
		logObject.Clone().Fatalf("LogModify: Old object interface passed is not of VolumeMgrStatus type")
	}
	// XXX remove?
	logObject.CloneAndAddField("diff", cmp.Diff(oldStatus, status)).
		Noticef("Zedagent status modify")
}

// LogDelete :
func (status VolumeMgrStatus) LogDelete(logBase *base.LogObject) {
	logObject := base.EnsureLogObject(logBase, base.VolumeMgrStatusLogType, status.Name,
		nilUUID, status.LogKey())
	logObject.Noticef("Zedagent status delete")

	base.DeleteLogObject(logBase, status.LogKey())
}

// LogKey :
func (status VolumeMgrStatus) LogKey() string {
	return string(base.VolumeMgrStatusLogType) + "-" + status.Key()
}
