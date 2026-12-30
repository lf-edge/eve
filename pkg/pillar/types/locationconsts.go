// Copyright (c) 2019,2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"strings"
)

const (
	// TmpDirname - used for files fed into pubsub as global subscriptions
	TmpDirname = "/run/global"

	// PersistDir - Location to store persistent files.
	PersistDir = "/persist"
	// PersistConfigDir is where we used to keep some configuration across reboots. Remove once upgradeconverter code is removed.
	PersistConfigDir = PersistDir + "/config"
	// PersistStatusDir is where we keep some configuration across reboots
	PersistStatusDir = PersistDir + "/status"
	// CertificateDirname - Location of certificates
	CertificateDirname = PersistDir + "/certs"
	// SealedDirName - directory sealed under TPM PCRs
	SealedDirName = PersistDir + "/vault"
	// VolumeEncryptedDirName - sealed directory used to store volumes
	VolumeEncryptedDirName = SealedDirName + "/volumes"
	// ClearDirName - directory which is not encrypted
	ClearDirName = PersistDir + "/clear"
	// VolumeClearDirName - Not encrypted directory used to store volumes
	VolumeClearDirName = ClearDirName + "/volumes"
	// PersistDebugDir - Location for service specific debug/traces
	PersistDebugDir = PersistDir + "/agentdebug"
	// PersistInstallerDir - location for installer output
	PersistInstallerDir = PersistDir + "/installer"
	// PersistKubelogDir - Location for kube service container logs
	PersistKubelogDir = PersistDir + "/kubelog"
	// SnapshotsDirname - location for snapshots
	SnapshotsDirname = PersistDir + "/snapshots"
	// SnapshotAppInstanceConfigFilename - file to store snapshot-related app instance config
	SnapshotAppInstanceConfigFilename = "appInstanceConfig.json"
	// SnapshotVolumesSnapshotStatusFilename - file to store volume snapshot status
	SnapshotVolumesSnapshotStatusFilename = "volumesSnapshotStatus.json"
	// SnapshotVolumesSnapshotCreatingFilename - file to store the volume snapshot
	// status of a snapshot that is not created. A version that only knows
	// SnapshotVolumesSnapshotStatusFilename takes that file for a snapshot
	// that exists.
	SnapshotVolumesSnapshotCreatingFilename = "volumesSnapshotStatus.creating.json"
	// SnapshotInstanceStatusFilename - file to store SnapshotInstanceStatus
	SnapshotInstanceStatusFilename = "snapshotInstanceStatus.json"
	// PersistCachePatchEnvelopes - folder to store inline patch envelopes
	PersistCachePatchEnvelopes = PersistDir + "/patchEnvelopesCache"
	// PersistCachePatchEnvelopesUsage - folder to store patch envelopes usage stat per app
	PersistCachePatchEnvelopesUsage = PersistDir + "/patchEnvelopesUsageCache"
	// HWWatchdogBootStatusFile holds the hardware watchdog boot status flag
	// names (one per line) recorded by pkg/watchdog at boot. A "CARDRESET"
	// entry means the watchdog reset the device on the previous boot.
	HWWatchdogBootStatusFile = PersistDir + "/hw_watchdog_bootstatus"

	// IdentityDirname - Config dir
	IdentityDirname = "/config"
	// ServerFileName - server file
	ServerFileName = IdentityDirname + "/server"
	// DeviceKeyName - device private key (if not in TPM)
	DeviceKeyName = IdentityDirname + "/device.key.pem"
	// OnboardCertName - Onboard certificate
	OnboardCertName = IdentityDirname + "/onboard.cert.pem"
	// OnboardKeyName - onboard key
	OnboardKeyName = IdentityDirname + "/onboard.key.pem"
	// RootCertFileName - what we trust for signatures and object encryption
	RootCertFileName = IdentityDirname + "/root-certificate.pem"
	// ImportGlobalConfigFile - old legacy file with ConfigItemValueMap items for bootstrapping
	ImportGlobalConfigFile = IdentityDirname + "/GlobalConfig/global.json"
	// BaseAuthorizedKeysFile - for an initial SSH key
	BaseAuthorizedKeysFile = IdentityDirname + "/authorized_keys"
	// BootstrapConfFileName - file to store initial device configuration for bootstrapping
	BootstrapConfFileName = IdentityDirname + "/bootstrap-config.pb"
	// RemoteAccessFlagFileName -- file to check for remote access configuration
	RemoteAccessFlagFileName = IdentityDirname + "/remote_access_disabled"
	// LocalAccessFlagFileName -- file whose presence keeps USB, VGA and console
	// access off whatever the configuration says
	LocalAccessFlagFileName = IdentityDirname + "/local_access_disabled"

	// ShareCertDirname - directory to place private proxy server certificates
	ShareCertDirname = "/usr/local/share/ca-certificates"

	// AppImgObj - name of app image type
	AppImgObj = "appImg.obj"
	// BaseOsObj - name of base image type
	BaseOsObj = "baseOs.obj"
	//ITokenFile contains the integrity token sent in attestation response
	ITokenFile = "/run/eve.integrity_token"
	//EveVersionFile contains the running version of EVE
	EveVersionFile = "/run/eve-release"
	//EveOriginVersionPattern matches the origin.<date>.<version> file created in
	//the config partition at install time.
	EveOriginVersionPattern = IdentityDirname + "/origin.*"
	//DefaultVaultName is the name of the default vault
	DefaultVaultName = "Application Data Store"

	// NewlogDir - newlog directories
	NewlogDir = "/persist/newlog"
	// NetTraceFolder - folder to store network traces
	NetTraceFolder = "/persist/nettrace"
	// NewlogCollectDir - newlog collect directory for temp log files
	NewlogCollectDir = NewlogDir + "/collect"
	// NewlogUploadDevDir - newlog device gzip file directory ready for upload
	NewlogUploadDevDir = NewlogDir + "/devUpload"
	// NewlogUploadAppDir - newlog app gzip file directory ready for upload
	NewlogUploadAppDir = NewlogDir + "/appUpload"
	// NewlogKeepSentQueueDir - a circular queue of gzip files already been sent
	NewlogKeepSentQueueDir = NewlogDir + "/keepSentQueue"
	// ZFSArcMaxSizeFile - file with zfs_arc_max size in bytes
	ZFSArcMaxSizeFile = "/hostfs/sys/module/zfs/parameters/zfs_arc_max"

	// DownloaderDir - storage for downloader
	DownloaderDir = SealedDirName + "/downloader"

	// VerifierDir - storage for verifier
	VerifierDir = SealedDirName + "/verifier"

	// ContainerdDir - path to user containerd storage
	ContainerdDir = SealedDirName + "/containerd"

	// ContainerdContentDir - path to containerd`s content store
	ContainerdContentDir = ContainerdDir + "/io.containerd.content.v1.content"

	// VtpmdCtrlSocket is UDS to ask vtpmd to launch SWTP instances for VMs
	VtpmdCtrlSocket = "/run/swtpm/vtpmd.ctrl.sock"
	// SwtpmCtrlSocketPath SWTPM per-vm socket path, the format string is filled with the App UUID
	SwtpmCtrlSocketPath = "/run/swtpm/%s.ctrl.sock"
	// SwtpmPidPath is SWTPM per-vm pid file path, the format string is filled with the App UUID
	SwtpmPidPath = "/run/swtpm/%s.pid"

	// MemoryMonitorDir - directory for memory monitor
	MemoryMonitorDir = PersistDir + "/memory-monitor"
	// MemoryMonitorOutputDir - directory for memory monitor output
	MemoryMonitorOutputDir = MemoryMonitorDir + "/output"
	// MemoryMonitorPSIStatsFile - file to store memory PSI (Pressure Stall Information) statistics
	MemoryMonitorPSIStatsFile = MemoryMonitorOutputDir + "/psi.txt"

	// OVMFSettingsDir - directory for OVMF settings, they are stored in per-domain files
	OVMFSettingsDir = SealedDirName + "/ovmf"
	// OVMFSettingsTemplate - template file for OVMF settings
	OVMFSettingsTemplate = "/usr/share/ovmf/OVMF_VARS.fd"
	// CustomOVMFSettingsDir - directory for custom OVMF settings (for different resolutions)
	CustomOVMFSettingsDir = "/hostfs/etc/ovmf"

	// HostKernel - kernel of the running rootfs, which the VMs container
	// apps run in boot with
	HostKernel = "/hostfs/boot/kernel"
	// RunxInitrd - initrd of the VMs container apps run in. It ships in
	// pillar's rootfs, which services reach through their /:/hostfs bind.
	RunxInitrd = "/hostfs/containers/services/pillar/rootfs/boot/runx-initrd"

	// CoverageDir - directory where coverage-instrumented zedbox binaries
	// write their binary coverage files (GOCOVERDIR).  Only used when EVE
	// is built with COVER=y (go build -cover -covermode=atomic).
	CoverageDir = PersistDir + "/coverage"

	// CheckpointDirname - directory for persisting received configuration
	// (from controller, LPS, etc.).
	CheckpointDirname = PersistDir + "/checkpoint"

	// LocalActiveAppConfigDir - directory to put JSON of the apps that are running.
	LocalActiveAppConfigDir = "/persist/vault/active-app-instance-config/"

	// K3sInitialVersionPath - file to store the first k3s version a node initializes to
	K3sInitialVersionPath = PersistKubelogDir + "/initial_k3s_version"

	// PolicyPcrFile - file to store TPM PCR policy indexes, this
	// is just a hint to know which PCRs to use for sealing/unsealing,
	// changing this file does not change the actual policy, hence
	// needs not be protected.
	PolicyPcrFile = PersistStatusDir + "/policy-pcr.json"

	// KvmToKubePendingFilename - marker under PersistStatusDir that EVE-kvm's
	// baseosmgr writes before converting the device to EVE-k. The first EVE-k
	// boot relocates the carried-over kvm volumes and removes it.
	KvmToKubePendingFilename = "kvm-to-k-pending"
)

var (
	// PersistDataset - parent dataset
	PersistDataset = strings.TrimLeft(PersistDir, "/")
	// PersistPool - parent pool
	PersistPool = PersistDataset
	// ClearDataset - dataset which is not encrypted
	ClearDataset = strings.TrimLeft(ClearDirName, "/")
	// SealedDataset - dataset sealed under TPM PCRs
	SealedDataset = strings.TrimLeft(SealedDirName, "/")
	// PersistReservedDataset - reserved dataset
	PersistReservedDataset = PersistDataset + "/reserved"
	//VolumeClearZFSDataset - dataset to create volumes without encryption
	VolumeClearZFSDataset = ClearDataset + "/volumes"
	//VolumeEncryptedZFSDataset - dataset to create volumes with encryption
	VolumeEncryptedZFSDataset = SealedDataset + "/volumes"
	// KvmParkedSealedDataset - the EVE-kvm filesystem vault that the EVE-k
	// vault migration renames aside. EVE-k keeps it until the app-volume zvols
	// it holds have been carried into PVCs; an EVE-kvm fallback puts it back.
	KvmParkedSealedDataset = SealedDataset + ".old"
	// KvmParkedVolumeEncryptedZFSDataset - the EVE-kvm encrypted app-volume
	// zvols inside KvmParkedSealedDataset
	KvmParkedVolumeEncryptedZFSDataset = KvmParkedSealedDataset + "/volumes"
	// EtcdZvol - zvol encrypted for etcd storage
	EtcdZvol = PersistDataset + "/etcd-storage"
	// WitnessZvol - zvol encrypted for the 2-node-HA witness's etcd.
	// Only created when InstallOptionWitnessZvol was given at install.
	WitnessZvol = PersistDataset + "/witness-storage"
	// WitnessZvolMarker records that WitnessZvol was reserved at install
	// time. The witness cannot tell a zvol that was never reserved from
	// one whose device node has not appeared yet, and the two need
	// opposite responses: fall back to vault-backed storage, or wait.
	// Written by vault once the zvol is created; on /persist so it is
	// readable before the vault is unsealed.
	WitnessZvolMarker = PersistDir + "/witness-zvol-reserved"
	// TpmMeasurementLogFile is a kernel exposed variable that contains the
	// TPM measurements and events log. Declared as a variable for test overrides.
	TpmMeasurementLogFile = "/hostfs/sys/kernel/security/tpm0/binary_bios_measurements"
	// TpmMeasurefsEventLog is the file containing the event log from the measure-config.
	// Declared as a variable for test overrides.
	TpmMeasurefsEventLog = PersistStatusDir + "/measurefs_tpm_event_log"
	// DeviceCertName - device certificate.
	// Declared as a variable for test overrides.
	DeviceCertName = IdentityDirname + "/device.cert.pem"
)
