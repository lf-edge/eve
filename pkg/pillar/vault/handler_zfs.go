// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	libzfs "github.com/andrewd-zededa/go-libzfs"
	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	etpm "github.com/lf-edge/eve/pkg/pillar/evetpm"
	"github.com/lf-edge/eve/pkg/pillar/kernelcmdline"
	"github.com/lf-edge/eve/pkg/pillar/types"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/eve/pkg/pillar/zfs"
	"golang.org/x/sys/unix"
)

const (
	zfsKeyDir                       = "/run/TmpVaultDir2"
	zfsKeyFile                      = zfsKeyDir + "/protector.key"
	vaultZvolPathWaitSeconds int64  = 20
	vaultFsType              string = "ext4"

	// cmdlineNoDirsync is the kernel cmdline flag to disable DIRSYNC for the vault mount.
	// DIRSYNC improves filesystem content consistency on power outage but introduces
	// significant I/O overhead in virtualized environments.
	// Set this flag when EVE runs as a VM.
	// Must be kept in sync with the grub function set_no_dirsync in pkg/grub/rootfs.cfg.
	cmdlineNoDirsync = "eve_no_dirsync"

	// vaultStagingSuffix and vaultBackupSuffix name the two datasets a
	// kvm -> EVE-k vault migration works with alongside the vault itself: the
	// zvol the contents are copied into, and the pre-migration vault parked
	// under a different name while the two are swapped.
	vaultStagingSuffix = "2"
	vaultBackupSuffix  = ".old"
)

// ZFSHandler handles vault operations with ZFS
type ZFSHandler struct {
	log     *base.LogObject
	options HandlerOptions
	ops     zfsVaultOps
	// zvolVault overrides the flavor zvolVaultSupported reports; nil reads the
	// running one.
	zvolVault *bool
}

// zvolVaultSupported reports whether this hypervisor flavor keeps the vault in
// a zvol rather than a filesystem dataset. Only EVE-k does.
func (h *ZFSHandler) zvolVaultSupported() bool {
	if h.zvolVault != nil {
		return *h.zvolVault
	}
	return base.IsHVTypeKube()
}

// zfsOps returns the storage operations the handler acts through, defaulting
// to the ones that drive the pool.
func (h *ZFSHandler) zfsOps() zfsVaultOps {
	if h.ops == nil {
		h.ops = wrapVaultOps(realZFSVaultOps{log: h.log}, h.log)
	}
	return h.ops
}

// GetOperationalInfo returns status of encryption and string with information
func (h *ZFSHandler) GetOperationalInfo() (info.DataSecAtRestStatus, string) {
	if !etpm.IsTpmEnabled() {
		// No encryption on platforms without a (working) TPM
		h.log.Trace("Setting status to disabled, TPM is not in use")
		return info.DataSecAtRestStatus_DATASEC_AT_REST_DISABLED,
			"TPM is either absent or not in use"
	}
	// Check if default zpool (i.e. "persist" dataset) is setup
	if !zfs.DatasetExist(h.log, types.PersistDataset) {
		h.log.Errorf("default ZFS zpool is not setup")
		return info.DataSecAtRestStatus_DATASEC_AT_REST_ERROR,
			"Default ZFS zpool is not setup"
	}
	encrypted, reason, err := h.vaultEncryption(types.SealedDataset)
	if err != nil {
		return info.DataSecAtRestStatus_DATASEC_AT_REST_ERROR, err.Error()
	}
	if !encrypted {
		return info.DataSecAtRestStatus_DATASEC_AT_REST_DISABLED, reason
	}
	return info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED,
		"ZFS Encryption is enabled for vaults"
}

// SetupDeprecatedVaults is dummy for ZFSHandler
func (h *ZFSHandler) SetupDeprecatedVaults() error {
	return nil
}

// SetHandlerOptions adjust handler options
func (h *ZFSHandler) SetHandlerOptions(options HandlerOptions) {
	h.options = options
}

// GetHandlerOptions returns handler options, with TpmKeyOnlyMode as unlocking
// resolved it
func (h *ZFSHandler) GetHandlerOptions() HandlerOptions {
	return h.options
}

// GetVaultStatuses returns statuses of vault(s)
func (h *ZFSHandler) GetVaultStatuses() []*types.VaultStatus {
	return []*types.VaultStatus{h.getVaultStatus(types.DefaultVaultName, types.SealedDataset)}
}

// UnlockDefaultVault e.g. zfs load-key persist/vault followed by
// zfs mount persist/vault
func (h *ZFSHandler) UnlockDefaultVault() error {
	return h.unlockVault(types.SealedDataset)
}

// RemoveDefaultVault removes vault from zfs
// e.g. zfs destroy -fr persist/vault
func (h *ZFSHandler) RemoveDefaultVault() error {
	ops := h.zfsOps()
	if err := ops.UnmountDataset(types.SealedDataset); err != nil {
		h.log.Errorf("Error unmounting vault %s, error=%v", types.SealedDataset, err)
		return err
	}

	if err := ops.DestroyDataset(types.SealedDataset); err != nil {
		h.log.Errorf("Error destroying vault %s, error=%v", types.SealedDataset, err)
		return err
	}

	// The migration datasets belong to the vault that was just destroyed, so
	// they go with it; leaving them would hand the fresh vault the caller
	// creates next a staging zvol holding an unrelated, possibly partial copy.
	// Non-fatal: nothing promotes a staging zvol without the swap marker, and
	// failing here would leave the device with no vault at all.
	if err := h.dropMigrationLeftovers(types.SealedDataset+vaultStagingSuffix,
		types.SealedDataset+vaultBackupSuffix); err != nil {
		h.log.Warnf("RemoveDefaultVault: %v", err)
	}
	if err := ops.ClearSwapMarker(); err != nil {
		h.log.Warnf("RemoveDefaultVault: cannot clear migration swap state: %v", err)
	}

	return nil
}

// SetupDefaultVault setups vaults on zfs, using zfs native encryption support
// when the vault is to be encrypted (see vaultEncryption)
func (h *ZFSHandler) SetupDefaultVault() error {
	// A migration interrupted by power loss can leave the vault path absent
	// with the data under a staging/backup dataset; recover before
	// vaultEncryption and the dataset-exists checks below look at the vault.
	if err := h.recoverInterruptedVaultMigration(types.SealedDataset); err != nil {
		return err
	}
	encrypted, reason, err := h.vaultEncryption(types.SealedDataset)
	if err != nil {
		return fmt.Errorf("cannot tell whether ZFS vault %s is to be encrypted: %w",
			types.SealedDataset, err)
	}
	if !encrypted {
		h.log.Noticef("ZFS vault %s is not encrypted: %s", types.SealedDataset, reason)
		if base.IsHVTypeKube() {
			if zfs.DatasetExist(h.log, types.SealedDataset) {
				// A device converted from EVE-kvm carries a filesystem-dataset
				// vault here, not the native EVE-k zvol+etcd layout. Migrate it
				// so a converted unencrypted vault ends up with the same layout a
				// fresh EVE-k install has, including the etcd-storage zvol. Once
				// migrated the vault is a zvol and we just mount it. (An
				// encrypted vault takes the path in unlockVault instead.)
				isZvol, err := zfs.IsDatasetTypeZvol(types.SealedDataset)
				if err != nil {
					return fmt.Errorf("error checking vault dataset type for %s: %v",
						types.SealedDataset, err)
				}
				if vaultNeedsZvolMigration(true, isZvol) {
					// Mount the carried-over fs vault as the copy source, then
					// migrate to the zvol layout unencrypted: an unencrypted
					// vault carries no key.
					if mounted, merr := zfs.IsDatasetMounted(types.SealedDataset); merr != nil {
						return merr
					} else if !mounted {
						if err := zfs.MountDataset(types.SealedDataset); err != nil {
							return err
						}
					}
					return h.migrateVaultFsToZvol(types.SealedDataset, "", false)
				}
				return h.mountVaultByDatasetType(types.SealedDataset)
			}
			if err := CreateZvolEtcd(h.log, types.EtcdZvol, "", false); err != nil {
				return fmt.Errorf("error creating zfs etcd zvol %s, error=%v",
					types.EtcdZvol, err)
			}
			if err := createWitnessZvolIfRequested(h.log, "", false); err != nil {
				return err
			}
			if err := CreateZvolVault(h.log, types.SealedDataset, "", false); err != nil {
				return fmt.Errorf("error creating unencrypted zfs vault %s, error=%v",
					types.SealedDataset, err)
			}
			return nil
		}
		if zfs.DatasetExist(h.log, types.SealedDataset) {
			return nil
		}
		if err := zfs.CreateDataset(types.SealedDataset); err != nil {
			return fmt.Errorf("error creating zfs vault %s, error=%v",
				types.SealedDataset, err)
		}
		return nil
	}

	if err := h.setupVault(types.SealedDataset); err != nil {
		return fmt.Errorf("error in setting up ZFS vault %s:%v", types.SealedDataset, err)
	}
	// Log the type of key used for unlocking default vault
	h.log.Noticef("default zfs vault unlocked using key type: %s",
		etpm.CompareLegacyandSealedKey(h.log).String())
	return nil
}

// vaultEncryption reports whether the vault at vaultPath is, or is to be
// created, encrypted, and the reason when it is not. An existing vault keeps
// what it was created with. A new one is encrypted only when the TPM can seal
// its key: a key the TPM cannot seal is kept in TPM NV storage with no PCR
// policy, which does not protect the data. It returns an error, rather than
// guess, when the TPM or the dataset cannot be read.
func (h *ZFSHandler) vaultEncryption(vaultPath string) (bool, string, error) {
	if !tpmEnabled() {
		return false, "TPM is either absent or not in use", nil
	}
	ops := h.zfsOps()
	if ops.DatasetExist(vaultPath) {
		encrypted, err := ops.IsEncrypted(vaultPath)
		if err != nil || encrypted {
			return encrypted, "", err
		}
		return false, h.unsealableReason("Vault was created without encryption"), nil
	}
	sealable, err := diskKeySealingSupported(h.log)
	if err != nil || sealable {
		return sealable, "", err
	}
	return false, h.unsealableReason("The disk key cannot be sealed"), nil
}

// unsealableReason says why the TPM cannot seal the disk key, or returns
// fallback when it can or the TPM cannot be read.
func (h *ZFSHandler) unsealableReason(fallback string) string {
	if pcr, err := pcrStatus(h.log); err == nil && pcr == info.PCRStatus_PCR_DISABLED {
		return "No PCR-SHA256 bank available"
	}
	if sealable, err := diskKeySealingSupported(h.log); err == nil && !sealable {
		return unmeasuredFirmwareReason
	}
	return fallback
}

// unlockVault loads the vault key and mounts the vault. The derivation that
// opened the vault is stored back into h.options so the caller can persist it.
// Only the key load is retried with the other derivation; a mount failure is
// not a key problem.
func (h *ZFSHandler) unlockVault(vaultPath string) error {
	if err := h.options.resolveUnlock(h.log, func(tpmKeyOnlyMode bool) error {
		return h.withStagedKey(tpmKeyOnlyMode, func() error {
			return h.loadDatasetKey(vaultPath)
		})
	}); err != nil {
		return err
	}

	// A migration whose swap completed but whose cleanup was interrupted
	// can leave vaultPath as the migrated zvol with a leftover .old backup.
	// Recover before deciding the native vs migration path.
	if err := h.recoverInterruptedVaultMigration(vaultPath); err != nil {
		return err
	}

	// zfs mount
	if base.IsHVTypeKube() {
		isZvol, err := zfs.IsDatasetTypeZvol(vaultPath)
		if err != nil {
			h.log.Errorf("Error checking vault dataset type for %s: %v", vaultPath, err)
			return err
		}
		if vaultNeedsZvolMigration(true, isZvol) {
			// Carried-over kvm filesystem vault on an EVE-k device (the device
			// was converted from EVE-kvm). Mount it as a filesystem so the
			// device boots, then migrate it in place to the zvol layout EVE-k
			// expects.
			h.log.Noticef("Detected carried-over kvm filesystem vault %s on EVE-k; migrating to zvol layout",
				vaultPath)
			if mounted, merr := zfs.IsDatasetMounted(vaultPath); merr != nil {
				h.log.Errorf("Error checking mount state of %s: %v", vaultPath, merr)
				return merr
			} else if !mounted {
				if err := zfs.MountDataset(vaultPath); err != nil {
					h.log.Errorf("Error mounting carried-over fs vault %s: %v", vaultPath, err)
					return err
				}
			}
			return h.withStagedKey(h.options.TpmKeyOnlyMode, func() error {
				return h.migrateVaultFsToZvol(vaultPath, zfsKeyFile, true)
			})
		}
		// Native EVE-k zvol vault.
		// zfs load-key here separately for types.EtcdZvol because we don't mount it here, only in kube.
		if err := h.withStagedKey(h.options.TpmKeyOnlyMode, func() error {
			return h.loadDatasetKey(types.EtcdZvol)
		}); err != nil {
			return err
		}
		// The parked kvm vault's app-volume zvols have device nodes only while
		// its key is loaded, and csihandler rolls PVCs out from them.
		if parked := vaultPath + vaultBackupSuffix; zfs.DatasetExist(h.log, parked) {
			if err := h.loadDatasetKeyIfUnavailable(parked); err != nil {
				h.log.Errorf("Cannot load the key of the parked kvm vault %s: %v", parked, err)
			}
		}
		// Same for the witness zvol, which the witness container mounts.
		// Optional, so a failure must not block the vault.
		if zfs.DatasetExist(h.log, types.WitnessZvol) {
			if err := h.loadDatasetKeyIfUnavailable(types.WitnessZvol); err != nil {
				h.log.Errorf("Cannot load the key of the witness zvol %s: %v",
					types.WitnessZvol, err)
			}
		}
		if err := MountVaultZvol(h.log, vaultPath); err != nil {
			h.log.Errorf("Error unlocking vault: %v", err)
			return err
		}
	} else {
		// A reverted migration puts back a vault whose key the load above did
		// not cover: it loaded the key of the migrated zvol.
		if err := h.loadDatasetKeyIfUnavailable(vaultPath); err != nil {
			h.log.Errorf("Error unlocking vault: %v", err)
			return err
		}
		if err := zfs.MountDataset(vaultPath); err != nil {
			h.log.Errorf("Error unlocking vault: %v", err)
			return err
		}
	}

	return nil
}

// vaultNeedsZvolMigration reports whether a just-unlocked ZFS vault must be
// migrated from the EVE-kvm filesystem-dataset layout to the EVE-k zvol
// layout. It is true only on EVE-k when the existing vault is a filesystem
// dataset (i.e. carried over from a kvm install during a cross-flavor update).
func vaultNeedsZvolMigration(isKube bool, vaultIsZvol bool) bool {
	return isKube && !vaultIsZvol
}

// mountVaultByDatasetType mounts vaultPath according to its actual ZFS dataset
// type: as a zvol-backed ext4 filesystem if it is a zvol (the native EVE-k
// layout), otherwise as a ZFS filesystem dataset (a carried-over EVE-kvm vault
// not yet migrated to the zvol layout). It assumes any required key is already
// loaded. Used where the type is not known up front (the no-TPM
// SetupDefaultVault path); unlockVault drives the type-aware migration itself.
func (h *ZFSHandler) mountVaultByDatasetType(vaultPath string) error {
	isZvol, err := zfs.IsDatasetTypeZvol(vaultPath)
	if err != nil {
		h.log.Errorf("mountVaultByDatasetType: IsDatasetTypeZvol(%s) failed: %v; assuming filesystem",
			vaultPath, err)
	}
	if isZvol {
		return MountVaultZvol(h.log, vaultPath)
	}
	h.log.Noticef("mountVaultByDatasetType: %s is a filesystem dataset (carried-over EVE-kvm vault); mounting as filesystem",
		vaultPath)
	return zfs.MountDataset(vaultPath)
}

// vaultMigrateMountpoint is the temporary mountpoint used while copying the
// carried-over filesystem vault into the new zvol-backed ext4 during migration.
const vaultMigrateMountpoint = "/run/vaultmgr/vault-migrate"

// migrateVaultFsToZvol migrates a carried-over EVE-kvm filesystem vault to the
// EVE-k zvol+ext4 layout, preserving the vault contents (containerd content
// store and metadata, downloader, verifier, configs). It must be called with
// the source filesystem vault mounted at /<vaultPath>. When encrypt is true the
// new zvols are created encrypted, which requires the vault unlock key already
// staged (the TPM path via unlockVault); when false they are created
// unencrypted (the no-TPM path via SetupDefaultVault).
//
// The sequence stages a new zvol "<vaultPath>2", copies the vault contents into
// it, records that the copy is complete, then swaps it into place: the old
// filesystem vault is renamed to "<vaultPath>.old" and the staging zvol is
// renamed to "<vaultPath>". The old vault stays parked there together with the
// kvm app-volume zvols under it, which the copy does not see: EVE-k rolls those
// into PVCs straight from the parked zvols, and a fallback to EVE-kvm puts the
// parked vault back. volumemgr destroys it once the EVE-k partition is
// committed and every carried volume has been consumed. Until the swap the
// staging zvol holds a partial copy and is dropped on any failure, so a
// fallback boot to EVE-kvm does not inherit a zvol holding up to the pool's
// free space. The caller reaches this only when a filesystem vault is present
// at vaultPath (i.e. the source is intact), so a leftover staging/backup
// dataset from an earlier attempt is safe to drop here. Interruption mid-swap
// (vaultPath briefly absent) is recovered by recoverInterruptedVaultMigration
// at the EVE-k call sites.
func (h *ZFSHandler) migrateVaultFsToZvol(vaultPath, keyFile string, encrypt bool) (err error) {
	ops := h.zfsOps()
	stagingDataset := vaultPath + vaultStagingSuffix
	backupDataset := vaultPath + vaultBackupSuffix

	// The same question recovery asks: is the vault about to be migrated the one
	// the parked backup was taken from, or a foreign vault created over it? The
	// entry cleanup below drops the migration datasets, which is only safe for
	// debris -- migrating a foreign vault would copy it over the contents held in
	// those datasets and destroy them on the way.
	foreign, err := h.foreignVaultInPlace(vaultPath)
	if err != nil {
		return err
	}

	if foreign && h.options.CurrentPartitionCommitted {
		// Committed: the vault in place is the one the device is keeping, so the
		// datasets are debris and the entry cleanup below is free to drop them.
		h.log.Noticef("migrateVaultFsToZvol: %s is not the vault %s was taken from, but the partition is committed; dropping both",
			vaultPath, backupDataset)
		foreign = false
	}
	if foreign {
		return fmt.Errorf("refusing to migrate %s: %s holds the pre-migration vault and %s is not the vault it was taken from; "+
			"the contents are in %s and %s", vaultPath, backupDataset, vaultPath, backupDataset, stagingDataset)
	}

	if err := h.dropMigrationLeftovers(stagingDataset, backupDataset); err != nil {
		return err
	}
	if err := ops.ClearSwapMarker(); err != nil {
		return fmt.Errorf("cannot clear migration swap state: %v", err)
	}

	// Size the staging zvol to the currently-free pool space (the source vault
	// is still present). Reusing the fresh-install vault creation gives the
	// staging zvol the same treatment a fresh-install EVE-k vault gets, just
	// sized to free space rather than the whole pool; peak usage is then ~the
	// vault contents.
	availBytes, err := ops.AvailableBytes(types.PersistDataset)
	if err != nil {
		return fmt.Errorf("cannot read %s available bytes: %v", types.PersistDataset, err)
	}
	if availBytes <= zfs.VolBlockSizeBytes {
		return fmt.Errorf("insufficient free space (%d bytes) to migrate vault %s",
			availBytes, vaultPath)
	}
	sizeBytes := availBytes - zfs.VolBlockSizeBytes
	// Decline up front when the free space cannot hold a second copy of the
	// vault: the copy below would run out of room part-way, and since the
	// source is left intact every following boot would retry and fail the same
	// way. A marginal pass can still hit ENOSPC because the ext4 on the zvol
	// spends some of its capacity on metadata; that leaves the source intact
	// too, it just reports the failure later.
	usedBytes, err := ops.UsedBytes(vaultPath)
	if err != nil {
		return fmt.Errorf("cannot read %s used bytes: %v", vaultPath, err)
	}
	if sizeBytes < usedBytes {
		return fmt.Errorf("insufficient free space to migrate vault %s: %d bytes free, %d bytes in use",
			vaultPath, sizeBytes, usedBytes)
	}

	// Empty etcd zvol: etcd/k3s start fresh on EVE-k, there is nothing to carry
	// over. Created after the space checks so that a declined migration leaves
	// nothing behind, and skipped if a prior attempt already created it.
	etcdCreatedHere := false
	if !ops.DatasetExist(types.EtcdZvol) {
		if err := ops.CreateEtcdZvol(types.EtcdZvol, keyFile, encrypt); err != nil {
			return fmt.Errorf("error creating etcd zvol %s: %v", types.EtcdZvol, err)
		}
		etcdCreatedHere = true
	}

	swapped := false
	defer func() {
		if err == nil || swapped {
			return
		}
		if cerr := h.dropMigrationLeftovers(stagingDataset, ""); cerr != nil {
			h.log.Errorf("migrateVaultFsToZvol: %v", cerr)
		}
		// Only the one this attempt created: an etcd zvol that was already
		// there belongs to the device, not to the migration. A device that
		// falls back to EVE-kvm runs no migration code, so nothing else would
		// reclaim it.
		if etcdCreatedHere {
			h.log.Warnf("Removing vault migration etcd zvol %s", types.EtcdZvol)
			if cerr := ops.DestroyDataset(types.EtcdZvol); cerr != nil {
				h.log.Errorf("migrateVaultFsToZvol: cannot remove etcd zvol %s: %v",
					types.EtcdZvol, cerr)
			}
		}
		if cerr := ops.ClearSwapMarker(); cerr != nil {
			h.log.Errorf("migrateVaultFsToZvol: cannot clear migration swap state: %v", cerr)
		}
	}()

	if err := ops.CreateVaultZvol(stagingDataset, keyFile, encrypt, sizeBytes); err != nil {
		return fmt.Errorf("error creating migration zvol %s: %v", stagingDataset, err)
	}

	if err := ops.FormatStagingZvol(stagingDataset); err != nil {
		return fmt.Errorf("migration zvol format error: %v", err)
	}
	mountpoint, err := ops.MountStaging(stagingDataset)
	if err != nil {
		return fmt.Errorf("migration zvol mount error: %v", err)
	}
	if err := ops.CopyTree("/"+vaultPath, mountpoint); err != nil {
		_ = ops.UnmountStaging(mountpoint)
		return err
	}
	if err := ops.UnmountStaging(mountpoint); err != nil {
		return fmt.Errorf("unmount migration zvol at %s: %v", mountpoint, err)
	}

	// Record the completed copy before the swap: this is what tells the next
	// boot that the staging zvol may be promoted rather than dropped, should
	// power be lost between the two renames below.
	if err := ops.MarkSwapReady(stagingDataset); err != nil {
		return fmt.Errorf("cannot record migration swap state: %v", err)
	}
	if err := ops.UnmountDataset(vaultPath); err != nil {
		return fmt.Errorf("unmount old fs vault %s: %v", vaultPath, err)
	}
	if err := ops.RenameDataset(vaultPath, backupDataset); err != nil {
		return fmt.Errorf("rename %s -> %s: %v", vaultPath, backupDataset, err)
	}
	if err := ops.RenameDataset(stagingDataset, vaultPath); err != nil {
		// Put the source back rather than lean on the next boot's recovery to
		// do it: the swap record is still in place, and a device whose EVE
		// version predates that recovery would create an empty vault over it.
		if rerr := ops.RenameDataset(backupDataset, vaultPath); rerr != nil {
			h.log.Errorf("migrateVaultFsToZvol: cannot restore %s from %s: %v",
				vaultPath, backupDataset, rerr)
		}
		return fmt.Errorf("rename %s -> %s: %v", stagingDataset, vaultPath, err)
	}
	swapped = true
	if err := ops.ClearSwapMarker(); err != nil {
		h.log.Warnf("migrateVaultFsToZvol: cannot clear migration swap state: %v", err)
	}
	h.log.Noticef("migrateVaultFsToZvol: parked the kvm vault at %s", backupDataset)

	if err := ops.MountVaultZvol(vaultPath); err != nil {
		return fmt.Errorf("mount migrated zvol vault %s: %v", vaultPath, err)
	}

	h.log.Noticef("Migrated ZFS vault %s from kvm filesystem layout to EVE-k zvol layout", vaultPath)
	return nil
}

// dropMigrationLeftovers destroys the staging and/or backup dataset of a vault
// migration. Either name may be empty to leave that dataset alone.
func (h *ZFSHandler) dropMigrationLeftovers(staging, backup string) error {
	ops := h.zfsOps()
	if staging != "" && ops.DatasetExist(staging) {
		h.log.Warnf("Removing vault migration zvol %s", staging)
		_ = ops.UnmountStaging(vaultMigrateMountpoint)
		_ = ops.UnmountDataset(staging)
		if err := ops.DestroyDataset(staging); err != nil {
			return fmt.Errorf("cannot remove migration zvol %s: %v", staging, err)
		}
	}
	if backup != "" && ops.DatasetExist(backup) {
		h.log.Warnf("Removing vault migration backup %s", backup)
		_ = ops.UnmountDataset(backup)
		if err := ops.DestroyDataset(backup); err != nil {
			return fmt.Errorf("cannot remove migration backup %s: %v", backup, err)
		}
	}
	return nil
}

// foreignVaultInPlace reports whether the vault at vaultPath is one the
// migration did not produce, sitting beside the pre-migration vault the swap
// parked. Both recovery and the migration consult it, because both would
// otherwise destroy the datasets that hold the only copies of the contents.
func (h *ZFSHandler) foreignVaultInPlace(vaultPath string) (bool, error) {
	ops := h.zfsOps()
	if !ops.DatasetExist(vaultPath) || !ops.DatasetExist(vaultPath+vaultBackupSuffix) {
		return false, nil
	}
	isZvol, err := ops.IsZvol(vaultPath)
	if err != nil {
		return false, fmt.Errorf("cannot read the type of %s: %v", vaultPath, err)
	}
	return !isZvol, nil
}

// vaultMigrationRecovery is what to do with the datasets a vault migration
// left behind.
type vaultMigrationRecovery int

const (
	// vaultMigrationNoop - nothing to act on.
	vaultMigrationNoop vaultMigrationRecovery = iota
	// vaultMigrationFinishSwap - promote the staging zvol to be the vault.
	vaultMigrationFinishSwap
	// vaultMigrationRestoreBackup - put the pre-migration vault back so that
	// the migration can be retried.
	vaultMigrationRestoreBackup
	// vaultMigrationDropLeftovers - the vault itself is in place; discard what
	// is left over.
	vaultMigrationDropLeftovers
	// vaultMigrationKeepLeftovers - a vault is in place but it is not the one
	// the interrupted swap was producing, so what is left over is the only copy
	// of the contents and must be kept.
	vaultMigrationKeepLeftovers
	// vaultMigrationKeepParked - EVE-k runs on the migrated zvol with the kvm
	// vault parked beside it; keep the parked vault for volumemgr to drain and
	// discard only a staging leftover.
	vaultMigrationKeepParked
	// vaultMigrationRevertSwap - EVE-kvm found the migrated zvol in place with
	// its own vault parked beside it: drop the zvol and put the parked vault
	// back.
	vaultMigrationRevertSwap
)

func (a vaultMigrationRecovery) String() string {
	switch a {
	case vaultMigrationFinishSwap:
		return "finish-swap"
	case vaultMigrationRestoreBackup:
		return "restore-backup"
	case vaultMigrationDropLeftovers:
		return "drop-leftovers"
	case vaultMigrationKeepLeftovers:
		return "keep-leftovers"
	case vaultMigrationKeepParked:
		return "keep-parked"
	case vaultMigrationRevertSwap:
		return "revert-swap"
	default:
		return "noop"
	}
}

// planVaultMigrationRecovery decides what to do with the staging and backup
// datasets of an interrupted or failed vault migration.
//
// zvolVaultSupported reports whether this hypervisor flavor can use a zvol as
// the vault. EVE-kvm cannot, so the completed copy on the staging zvol is of no
// use to it and the pre-migration filesystem vault is what has to come back.
//
// swapStaged reports whether the staging dataset was recorded as holding a
// complete copy of the vault, which migrateVaultFsToZvol writes just before
// the rename swap. Without that record the staging dataset may hold a
// partially copied vault and must never be promoted: a failed migration
// reports the vault as unusable, which leads vaultmgr to destroy the vault and
// set up a fresh one, and that arrives here with the vault absent and a
// staging dataset in place.
func planVaultMigrationRecovery(vaultExists, vaultIsZvol, stagingExists, backupExists,
	swapStaged, partitionCommitted, zvolVaultSupported bool) vaultMigrationRecovery {
	if vaultExists {
		// A completed swap: the migrated zvol in place and the kvm vault parked.
		// EVE-k keeps the parked vault whatever the partition state, because its
		// app-volume zvols are the source of PVCs that may not exist yet.
		// EVE-kvm cannot mount the zvol, so it takes its parked vault back.
		if vaultIsZvol && backupExists {
			if zvolVaultSupported {
				return vaultMigrationKeepParked
			}
			return vaultMigrationRevertSwap
		}
		// EVE-kvm never migrates, so a vault in place beside a parked
		// pre-migration vault is one EVE-kvm created after the swap renamed the
		// original aside -- whatever the partition state says. The parked dataset
		// holds the contents and outranks reclaiming the pool space.
		if !zvolVaultSupported && backupExists {
			return vaultMigrationKeepLeftovers
		}
		// Once the running partition is committed the device is not reverting to
		// the other flavor, so the pre-migration vault has nothing left to be a
		// fallback for and neither dataset is worth the pool space. Keeping them
		// is only right while a revert is still possible.
		if partitionCommitted && (stagingExists || backupExists) {
			return vaultMigrationDropLeftovers
		}
		// A parked pre-migration vault beside a vault that is not the migrated
		// zvol means the one in place cannot be the one that was parked: the swap
		// renamed the original aside and something else created a vault over the
		// gap. Destroying the datasets there discards both the parked original
		// and the completed copy, the only two places the contents still exist.
		// A staging zvol with no parked backup is ordinary debris from an attempt
		// that never reached the swap, and stays droppable.
		if !vaultIsZvol && backupExists {
			return vaultMigrationKeepLeftovers
		}
		if stagingExists || backupExists {
			return vaultMigrationDropLeftovers
		}
		return vaultMigrationNoop
	}
	// Promoting the staging zvol would leave EVE-kvm with a vault it cannot
	// mount; putting the filesystem vault back lets it boot and leaves the next
	// EVE-k attempt to redo the copy.
	if backupExists && !zvolVaultSupported {
		return vaultMigrationRestoreBackup
	}
	if stagingExists && swapStaged {
		return vaultMigrationFinishSwap
	}
	if backupExists {
		return vaultMigrationRestoreBackup
	}
	if stagingExists {
		return vaultMigrationDropLeftovers
	}
	return vaultMigrationNoop
}

// recoverInterruptedVaultMigration reconstructs a ZFS vault migration that was
// interrupted by power loss mid-swap, so that neither hypervisor flavor
// mistakes it for a fresh install and creates an empty vault (losing all blobs)
// or fails to unlock. It is a no-op when no migration datasets are present.
//
// The swap renames the old fs vault to <vaultPath>.old and then renames the
// staging zvol to <vaultPath>. If power is lost between those two renames,
// vaultPath is absent while the migrated data sits under the staging zvol (and
// the old data under .old); this finishes that swap. If only the old vault
// survived, it is restored so that migration can restart.
func (h *ZFSHandler) recoverInterruptedVaultMigration(vaultPath string) error {
	ops := h.zfsOps()
	staging := vaultPath + vaultStagingSuffix
	backup := vaultPath + vaultBackupSuffix
	stagingExists := ops.DatasetExist(staging)
	backupExists := ops.DatasetExist(backup)
	marked, err := ops.SwapMarkedDataset()
	if err != nil {
		return fmt.Errorf("cannot read migration swap state: %v", err)
	}
	if !stagingExists && !backupExists {
		if marked == "" {
			return nil
		}
		return ops.ClearSwapMarker()
	}

	vaultExists := ops.DatasetExist(vaultPath)
	vaultIsZvol := false
	if vaultExists {
		isZvol, zerr := ops.IsZvol(vaultPath)
		if zerr != nil {
			// Treat an unreadable type as "not the migrated vault": that is the
			// side that keeps the leftovers rather than destroying them.
			h.log.Errorf("recoverInterruptedVaultMigration: cannot read the type of %s: %v; assuming filesystem",
				vaultPath, zerr)
		}
		vaultIsZvol = isZvol
	}
	swapStaged := marked == staging
	zvolVaultSupported := h.zvolVaultSupported()
	action := planVaultMigrationRecovery(vaultExists, vaultIsZvol, stagingExists, backupExists,
		swapStaged, h.options.CurrentPartitionCommitted, zvolVaultSupported)
	h.log.Noticef("recoverInterruptedVaultMigration(%s): leftover migration state (staging=%v backup=%v vault=%v vaultIsZvol=%v swapStaged=%v committed=%v zvolVault=%v): %s",
		vaultPath, stagingExists, backupExists, vaultExists, vaultIsZvol, swapStaged,
		h.options.CurrentPartitionCommitted, zvolVaultSupported, action)

	if action == vaultMigrationKeepLeftovers {
		// Nothing is destroyed and the swap record is left in place: it names the
		// dataset holding the completed copy, and it is the only thing that says
		// this vault is not the one the migration was producing.
		h.log.Errorf("recoverInterruptedVaultMigration(%s): the vault in place is not the migrated zvol while %s/%s are present; "+
			"keeping them, the vault contents are in those datasets and not in %s",
			vaultPath, staging, backup, vaultPath)
		return nil
	}

	dropBackup := backup
	switch action {
	case vaultMigrationFinishSwap:
		if err := ops.RenameDataset(staging, vaultPath); err != nil {
			return fmt.Errorf("finish interrupted migration rename %s -> %s: %v",
				staging, vaultPath, err)
		}
		dropBackup = ""
	case vaultMigrationRestoreBackup:
		if err := ops.RenameDataset(backup, vaultPath); err != nil {
			return fmt.Errorf("restore interrupted migration rename %s -> %s: %v",
				backup, vaultPath, err)
		}
	case vaultMigrationKeepParked:
		dropBackup = ""
	case vaultMigrationRevertSwap:
		if err := h.revertCompletedSwap(vaultPath, backup); err != nil {
			return err
		}
	}

	// Best effort: a failure to discard a leftover just leaves it for the next
	// boot, and nothing promotes a staging zvol without the swap marker.
	if err := h.dropMigrationLeftovers(staging, dropBackup); err != nil {
		h.log.Warnf("recoverInterruptedVaultMigration: %v", err)
	}
	if err := ops.ClearSwapMarker(); err != nil {
		h.log.Warnf("recoverInterruptedVaultMigration: cannot clear migration swap state: %v", err)
	}
	return nil
}

// revertCompletedSwap gives EVE-kvm back the vault a completed migration parked
// at backup, discarding the migrated zvol at vaultPath together with what EVE-k
// wrote to it and to the etcd zvol before falling back. The etcd zvol goes
// first and the parked vault is renamed back last, so an interruption leaves a
// state the next boot plans the same way or as vaultMigrationRestoreBackup.
func (h *ZFSHandler) revertCompletedSwap(vaultPath, backup string) error {
	ops := h.zfsOps()
	if ops.DatasetExist(types.EtcdZvol) {
		if err := ops.DestroyDataset(types.EtcdZvol); err != nil {
			return fmt.Errorf("revert migration: cannot remove etcd zvol %s: %v",
				types.EtcdZvol, err)
		}
	}
	if err := ops.DestroyDataset(vaultPath); err != nil {
		return fmt.Errorf("revert migration: cannot remove migrated vault %s: %v",
			vaultPath, err)
	}
	if err := ops.RenameDataset(backup, vaultPath); err != nil {
		return fmt.Errorf("revert migration rename %s -> %s: %v", backup, vaultPath, err)
	}
	h.log.Noticef("revertCompletedSwap: restored the kvm vault %s from %s", vaultPath, backup)
	return nil
}

// withStagedKey stages the vault key derived with tpmKeyOnlyMode, runs fn with
// the key file in place, and shreds it once fn returns. Everything that reads
// the key from zfsKeyFile -- `zfs load-key` and the encrypted zvol creates --
// must run inside fn.
func (h *ZFSHandler) withStagedKey(tpmKeyOnlyMode bool, fn func() error) error {
	// we never unlock or create a deprecated vault in ZFS (we never created those)
	// cloudKeyOnlyMode=false, useSealedKey=true
	unstage, err := stageKey(h.log, false, true, tpmKeyOnlyMode, zfsKeyDir, zfsKeyFile)
	if err != nil {
		return err
	}
	defer unstage()
	return fn()
}

// loadDatasetKey hands the staged vault key to `zfs load-key` for dataset. The
// caller must run it inside a withStagedKey scope.
func (h *ZFSHandler) loadDatasetKey(dataset string) error {
	args := []string{"load-key", dataset}
	if stdOut, stdErr, err := execCmd(types.ZFSBinary, args...); err != nil {
		h.log.Errorf("Error loading key for %s: %v, %s, %s",
			dataset, err, stdOut, stdErr)
		return err
	}
	return nil
}

// loadDatasetKeyIfUnavailable loads the vault key for dataset unless its key is
// already loaded or it is not encrypted. It stages the key with the derivation
// the vault unlock resolved.
func (h *ZFSHandler) loadDatasetKeyIfUnavailable(dataset string) error {
	keyStatus, err := zfs.GetDatasetKeyStatus(dataset)
	if err != nil {
		return err
	}
	if keyStatus != "unavailable" {
		return nil
	}
	return h.withStagedKey(h.options.TpmKeyOnlyMode, func() error {
		return h.loadDatasetKey(dataset)
	})
}

// e.g. zfs create -o encryption=aes-256-gcm -o keylocation=file://tmp/raw.key -o keyformat=raw persist/vault
func (h *ZFSHandler) createVault(vaultPath string) error {
	if err := h.withStagedKey(h.options.TpmKeyOnlyMode, func() error {
		if base.IsHVTypeKube() {
			if err := CreateZvolEtcd(h.log, types.EtcdZvol, zfsKeyFile, true); err != nil {
				return fmt.Errorf("error creating zfs etcd zvol %s, error=%v", types.EtcdZvol, err)
			}
			if err := createWitnessZvolIfRequested(h.log, zfsKeyFile, true); err != nil {
				return err
			}
			if err := CreateZvolVault(h.log, vaultPath, zfsKeyFile, true); err != nil {
				h.log.Errorf("Error creating zfs vault %s, error=%v", vaultPath, err)
				return err
			}
			return nil
		}
		if err := zfs.CreateVaultDataset(vaultPath, zfsKeyFile); err != nil {
			h.log.Errorf("Error creating zfs vault %s, error=%v", vaultPath, err)
			return err
		}
		return nil
	}); err != nil {
		return err
	}

	h.log.Functionf("Created new vault %s", vaultPath)
	return nil
}

// e.g. zfs get keystatus persist/vault
func (h *ZFSHandler) checkZfsKeyStatus(vaultPath string) error {
	if _, err := zfs.GetDatasetKeyStatus(vaultPath); err != nil {
		h.log.Tracef("keystatus query for %s results in error=%v",
			vaultPath, err)
		return err
	}

	return nil
}

func (h *ZFSHandler) setupVault(vaultPath string) error {
	// A migration interrupted by power loss can leave vaultPath absent with
	// the data under a staging/backup dataset; recover before deciding this is
	// a fresh install, which would create an empty vault and lose the blobs.
	// EVE-kvm reaches this too: the swap runs while upgrading to EVE-k, so a
	// fallback to EVE-kvm is what boots into the window the swap left open.
	if err := h.recoverInterruptedVaultMigration(vaultPath); err != nil {
		return err
	}
	// zfs get keystatus returns success as long as vaultPath is a dataset,
	// (even if not mounted yet), so use it to check dataset presence
	if err := h.checkZfsKeyStatus(vaultPath); err == nil {
		//present, call unlock
		return h.unlockVault(vaultPath)
	}
	// If it does not exist then the mount presumbly does not exist either but
	// double check.
	if !isDirEmpty(h.log, vaultPath) {
		h.log.Noticef("Not disturbing non-empty vault(%s)",
			vaultPath)
	} else {
		h.log.Warnf("Clear saved keys for empty vault(%s)",
			vaultPath)
		if err := etpm.WipeOutStaleSealedKeyIfAny(); err != nil {
			h.log.Errorf("WipeOutStaleSealKeyIfAny failed: %s", err)
		}
	}
	// try creating the dataset
	return h.createVault(vaultPath)
}

func (h *ZFSHandler) getVaultStatus(vaultName, vaultPath string) *types.VaultStatus {
	status := types.VaultStatus{}
	status.Name = vaultName

	status.PCRStatus, _ = pcrStatus(h.log)

	zfsEncryptStatus, zfsEncryptError := h.GetOperationalInfo()
	if zfsEncryptStatus != info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED {
		status.Status = zfsEncryptStatus
		status.SetErrorDescription(types.ErrorDescription{Error: zfsEncryptError})
	} else {
		if err := h.checkOperationalStatus(vaultPath); err != nil {
			h.log.Errorf("Status failed, %s", err)
			status.Status = info.DataSecAtRestStatus_DATASEC_AT_REST_ERROR
			if status.PCRStatus == info.PCRStatus_PCR_ENABLED {
				if pcrs, err := etpm.FindMismatchingPCRs(); err == nil {
					status.MismatchingPCRs = pcrs
				}
			}
			errStr := err.Error()
			if pcrsStr := types.FormatMismatchingPCRs(status.MismatchingPCRs); pcrsStr != "" {
				errStr += "; " + pcrsStr
			}
			status.SetErrorDescription(types.ErrorDescription{Error: errStr})
		} else {
			h.log.Functionf("checkOperStatus returns ok for %s", vaultPath)
			status.Status = info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED
		}
	}
	return &status
}

// checkOperationalStatus returns nil if for vaultPath properties
// for in ZFS have the following values:
// mounted:yes keystatus:available encryption:aes-256-gcm;
// else return err
func (h *ZFSHandler) checkOperationalStatus(vaultPath string) error {
	dataset, err := libzfs.DatasetOpen(vaultPath)
	if err != nil {
		return err
	}
	defer dataset.Close()

	if dataset.Type == libzfs.DatasetTypeFilesystem {
		mounted, err := dataset.GetProperty(libzfs.DatasetPropMounted)
		if err != nil {
			return fmt.Errorf("DatasetExist(%s): Get property PropMounted failed. %s",
				vaultPath, err.Error())
		}

		//Expect mounted:yes keystatus:available encryption:aes-256-gcm
		if mounted.Value != "yes" {
			return fmt.Errorf("DatasetExist(%s): Dataset is not mounted. value: %s",
				vaultPath, mounted.Value)
		}
	}

	encryption, err := dataset.GetProperty(libzfs.DatasetPropEncryption)
	if err != nil {
		return fmt.Errorf("DatasetExist(%s): Get property Encryption failed. %s",
			vaultPath, err.Error())

	}

	// This property is not available for a dataset if no options associated
	// with the key were specified during it's creation.
	keyStatus, err := dataset.GetProperty(libzfs.DatasetPropKeyStatus)
	if err != nil {
		return fmt.Errorf("DatasetExist(%s): Get property KeyStatus failed. %s",
			vaultPath, err.Error())

	}

	if keyStatus.Value != "available" {
		return fmt.Errorf("DatasetExist(%s): Key is not loaded. value: %s",
			vaultPath, keyStatus.Value)
	}

	if encryption.Value != "aes-256-gcm" {
		return fmt.Errorf("DatasetExist(%s): Encryption is not enabled. value: %s",
			vaultPath, encryption.Value)
	}

	return nil
}

// waitBlockDevice waits up to seconds for path to resolve to a block device.
// A zvol's /dev/zvol link is made by udev, so right after a dataset rename the
// path can still be missing, or still be the directory of links that belonged
// to a filesystem dataset of that name. Each state is logged when first seen.
func waitBlockDevice(log *base.LogObject, path string, seconds int64) error {
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	last := ""
	for {
		state := blockDeviceState(path)
		if state == "" {
			return nil
		}
		if state != last {
			log.Warnf("waitBlockDevice %s: %s", path, state)
			last = state
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is not a block device after %d seconds: %s",
				path, seconds, state)
		}
		time.Sleep(time.Second)
	}
}

// blockDeviceState returns "" when path resolves to a block device, and
// otherwise describes what is there instead.
func blockDeviceState(path string) string {
	fi, err := os.Stat(path)
	switch {
	case os.IsNotExist(err):
		return "missing"
	case err != nil:
		return err.Error()
	case fi.Mode()&os.ModeDevice != 0 && fi.Mode()&os.ModeCharDevice == 0:
		return ""
	case fi.IsDir():
		entries, _ := os.ReadDir(path)
		return fmt.Sprintf("a directory with %d entries", len(entries))
	default:
		return "mode " + fi.Mode().String()
	}
}

// zvolIDPath is the helper the zvol udev rule runs to name /dev/zvol links.
const zvolIDPath = "/usr/lib/udev/zvol_id"

// findZvolDevice returns the /dev/zd* node of the zvol named dataset, found by
// asking each zvol its name the way the udev rule does. It is the fallback for
// a /dev/zvol link udev has not made.
func findZvolDevice(log *base.LogObject, dataset string) (string, error) {
	nodes, err := filepath.Glob("/sys/block/zd*")
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		dev := "/dev/" + filepath.Base(n)
		out, err := base.Exec(log, zvolIDPath, dev).Output()
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(out)) == dataset {
			return dev, nil
		}
	}
	return "", fmt.Errorf("no zvol device is named %s", dataset)
}

// TrimVault reclaims blocks freed by ext4 that were never returned to the
// underlying ZFS zvol (ghost blocks). Only /persist/vault is trimmed here;
// the etcd-storage zvol is mounted at /var/lib inside the kube container,
// not the pillar container, so it is not reachable from this call site.
// No-op on non-EVE-k/non-ZFS handlers. timeout bounds the fstrim run;
// 0 means run to completion. Callers run this off the main goroutine.
func (h *ZFSHandler) TrimVault(timeout time.Duration) error {
	if !base.IsHVTypeKube() {
		return nil
	}

	timeoutDur := timeout
	timeoutDesc := timeout.String()
	if timeoutDur == 0 {
		timeoutDur = 365 * 24 * time.Hour
		timeoutDesc = "unlimited"
	}

	mountPoint := "/" + types.SealedDataset
	h.log.Noticef("TrimVault: starting fstrim %s (timeout %s)", mountPoint, timeoutDesc)
	start := time.Now()
	out, err := base.Exec(h.log, "fstrim", mountPoint).
		WithUnlimitedTimeout(timeoutDur).CombinedOutput()
	elapsed := time.Since(start)
	if err != nil {
		h.log.Errorf("TrimVault: fstrim %s failed after %s: %v (%s)", mountPoint, elapsed, err, out)
		return fmt.Errorf("fstrim %s failed after %s: %v (%s)", mountPoint, elapsed, err, out)
	}
	h.log.Noticef("TrimVault: fstrim %s completed in %s", mountPoint, elapsed)
	return nil
}

// MountVaultZvol Wrapper with wait for device
func MountVaultZvol(log *base.LogObject, datasetPath string) error {
	devPath := zfs.GetZvolPath(datasetPath)
	if err := waitBlockDevice(log, devPath, vaultZvolPathWaitSeconds); err != nil {
		zd, zerr := findZvolDevice(log, datasetPath)
		if zerr != nil {
			return fmt.Errorf("Vault zvol dev path missing: %v; %v", err, zerr)
		}
		log.Warnf("MountVaultZvol: %v; mounting %s, which zvol_id names %s",
			err, zd, datasetPath)
		devPath = zd
	}

	_, err := os.Stat("/" + types.SealedDataset)
	if err != nil {
		if os.IsNotExist(err) {
			err = os.Mkdir("/"+types.SealedDataset, 0755)
			if err != nil {
				return fmt.Errorf("MountVaultZvol path %s creation error: %v", "/"+types.SealedDataset, err)
			}
		}
	}

	err = unix.Mount(devPath, "/"+types.SealedDataset, vaultFsType, vaultMountFlags(), "")
	if err != nil {
		return fmt.Errorf("mount of %s to %s err:%v", devPath, "/"+types.SealedDataset, err)
	}
	return nil
}

// vaultMountFlags returns the mount flags for a zvol-backed vault filesystem.
func vaultMountFlags() uintptr {
	if noDirsyncRequested() {
		return unix.MS_NOATIME
	}
	return unix.MS_DIRSYNC | unix.MS_NOATIME
}

func noDirsyncRequested() bool {
	cmdline, _ := kernelcmdline.Current()
	return cmdline.Has(cmdlineNoDirsync)
}

// formatZvol apply an ext4 fs to the device path given
func formatZvol(log *base.LogObject, zvolDevPath string, fsType string) error {
	// Not enabling encryption...its already set on the zvol
	ctx := context.Background()
	args := []string{zvolDevPath}
	output, err := base.Exec(log, "/sbin/mkfs."+fsType, args...).WithContext(ctx).WithUnlimitedTimeout(3600 * time.Second).CombinedOutput()
	if err != nil {
		return fmt.Errorf("formatZvol dev:%s, stdout:%s, err:%v", zvolDevPath, output, err)
	}
	return nil
}

// CreateZvolVault Create and mount an empty vault dataset zvol
func CreateZvolVault(log *base.LogObject, datasetName string, zfsKeyFile string, encrypted bool) error {
	// Remaining space in the pool
	sizeBytes := uint64(0)

	parentDatasetName := datasetName
	if strings.Contains(parentDatasetName, "/") {
		datasetParts := strings.Split(parentDatasetName, "/")
		parentDatasetName = datasetParts[0]
	}

	sizeBytes, err := zfs.GetDatasetAvailableBytes(parentDatasetName)
	if err != nil {
		return fmt.Errorf("Dataset %s available bytes read error: %v", parentDatasetName, err)
	}
	// Shift back to allow for alignUp space.
	sizeBytes = sizeBytes - zfs.VolBlockSizeBytes

	err = zfs.CreateVaultVolumeDataset(log, datasetName, zfsKeyFile, encrypted, sizeBytes, "zstd", zfs.VolBlockSizeBytes)
	if err != nil {
		return fmt.Errorf("Vault zvol creation error; %v", err)
	}

	devPath := zfs.GetZvolPath(types.SealedDataset)
	// Sometimes we wait for /dev path to the zvol to appear
	// Since this only occurs on first boot, we can afford to be patient
	if err = waitBlockDevice(log, devPath, vaultZvolPathWaitSeconds); err != nil {
		return fmt.Errorf("Vault zvol dev path missing: %v", err)
	}

	if err = formatZvol(log, devPath, vaultFsType); err != nil {
		return fmt.Errorf("Vault zvol format error: %v", err)
	}

	if err = MountVaultZvol(log, types.SealedDataset); err != nil {
		return fmt.Errorf("Vault zvol mount error: %v", err)
	}
	return nil
}

// CreateZvolEtcd Create and mount an empty vault dataset zvol
func CreateZvolEtcd(log *base.LogObject, datasetName string, zfsKeyFile string, encrypted bool) error {
	return createEtcdSizedZvol(log, datasetName, zfsKeyFile, encrypted, "Etcd")
}

// CreateZvolWitness creates the zvol backing the 2-node-HA witness's
// etcd. Sized like the etcd zvol, because a witness is a full etcd
// voting member: it replicates the entire keyspace and raft log, so its
// database grows to the same size as any other member's. "Lightweight"
// describes the witness's compute footprint, not its storage.
func CreateZvolWitness(log *base.LogObject, datasetName string, zfsKeyFile string, encrypted bool) error {
	return createEtcdSizedZvol(log, datasetName, zfsKeyFile, encrypted, "Witness")
}

// createEtcdSizedZvol creates and formats an etcd-shaped zvol: fixed
// size from InstallOptionEtcdSizeGB, 4 KiB blocks to match etcd's write
// granularity, and compression off so it does not add latency to the
// fsync on every raft append. what names the zvol in error messages.
func createEtcdSizedZvol(log *base.LogObject, datasetName string, zfsKeyFile string,
	encrypted bool, what string) error {
	etcdSizeGb, err := getEtcdSizeSetting()
	if err != nil {
		log.Errorf("Using default %d GB, can't read etcd size setting: %v", etcdSizeGb, err)
	}
	etcdSizeBytes := uint64(1024 * 1024 * 1024 * uint64(etcdSizeGb))

	err = zfs.CreateVaultVolumeDataset(log, datasetName, zfsKeyFile, encrypted, etcdSizeBytes, "off", base.EtcdVolBlockSizeBytes)
	if err != nil {
		return fmt.Errorf("Vault %s zvol creation error: %v", what, err)
	}

	devPath := zfs.GetZvolPath(datasetName)
	// Sometimes we wait for /dev path to the zvol to appear
	// Since this only occurs on first boot, we can afford to be patient
	if err = waitBlockDevice(log, devPath, vaultZvolPathWaitSeconds); err != nil {
		return fmt.Errorf("Vault %s zvol dev path missing: %v", what, err)
	}

	if err = formatZvol(log, devPath, vaultFsType); err != nil {
		return fmt.Errorf("Vault %s zvol format error: %v", what, err)
	}
	return nil
}

// witnessZvolRequested reports whether InstallOptionWitnessZvol was
// given on the kernel command line at install time.
//
// The reservation has to happen here, before CreateZvolVault claims the
// remaining pool: these zvols are thick-provisioned, so once the vault
// has taken the rest there is no space left to carve a witness zvol out
// of. That is also why this cannot be enabled later on a device already
// in the field; those fall back to a vault-backed directory instead.
func witnessZvolRequested(log *base.LogObject) bool {
	cmdline, err := kernelcmdline.Current()
	if err != nil {
		log.Errorf("Not reserving witness zvol, can't read the kernel command line: %v", err)
		return false
	}
	return cmdline.Has(base.InstallOptionWitnessZvol)
}

// createWitnessZvolIfRequested reserves the witness zvol when the
// install option asked for it. Must run before CreateZvolVault.
func createWitnessZvolIfRequested(log *base.LogObject, zfsKeyFile string, encrypted bool) error {
	if !witnessZvolRequested(log) {
		return nil
	}
	log.Noticef("%s given; reserving witness zvol %s",
		base.InstallOptionWitnessZvol, types.WitnessZvol)
	if err := CreateZvolWitness(log, types.WitnessZvol, zfsKeyFile, encrypted); err != nil {
		return fmt.Errorf("error creating zfs witness zvol %s, error=%v",
			types.WitnessZvol, err)
	}
	// Record the reservation so the witness knows to wait for the device
	// node rather than fall back to vault-backed storage.
	if err := fileutils.WriteRename(types.WitnessZvolMarker, []byte{}); err != nil {
		return fmt.Errorf("error writing witness zvol marker %s, error=%v",
			types.WitnessZvolMarker, err)
	}
	return nil
}

func getEtcdSizeSetting() (uint32, error) {
	size := base.DefaultEtcdSizeGB
	cmdline, err := kernelcmdline.Current()
	if err != nil {
		return size, err
	}
	value, ok := cmdline.Value(base.InstallOptionEtcdSizeGB)
	if !ok {
		return size, nil
	}
	valGB, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return size, err
	}
	return uint32(valGB), nil
}
