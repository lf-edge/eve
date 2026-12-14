// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFstrimBinaryExists verifies that fstrim is present on PATH. TrimVault
// depends on it; a missing binary would silently fail at runtime on first boot.
func TestFstrimBinaryExists(t *testing.T) {
	_, err := exec.LookPath("fstrim")
	assert.NoError(t, err, "fstrim must be present on PATH; TrimVault will fail without it")
}

func TestFsUsedBytes(t *testing.T) {
	assert.Equal(t, uint64(0), fsUsedBytes(1000, 1000))
	assert.Equal(t, uint64(100), fsUsedBytes(1000, 900))
	// a full filesystem uses the whole zvol, its metadata included
	assert.Equal(t, uint64(1000), fsUsedBytes(1000, 0))
	assert.Equal(t, uint64(0), fsUsedBytes(1000, 2000))
}

func TestTrimmableFromUsage(t *testing.T) {
	assert.Equal(t, uint64(0), trimmableFromUsage(0, 0))
	assert.Equal(t, uint64(0), trimmableFromUsage(100, 100))
	assert.Equal(t, uint64(900), trimmableFromUsage(1000, 100))
	// ext4 grew between the two reads
	assert.Equal(t, uint64(0), trimmableFromUsage(100, 1000))
}

// TestVaultNeedsZvolMigration covers the decision that drives whether a
// just-unlocked ZFS vault is migrated from the EVE-kvm filesystem layout to
// the EVE-k zvol layout. Migration is needed only on EVE-k when the existing
// vault is still a filesystem dataset.
func TestVaultNeedsZvolMigration(t *testing.T) {
	tests := []struct {
		name        string
		isKube      bool
		vaultIsZvol bool
		want        bool
	}{
		{name: "kvm fs vault", isKube: false, vaultIsZvol: false, want: false},
		{name: "kvm zvol (n/a)", isKube: false, vaultIsZvol: true, want: false},
		{name: "k carried-over fs vault", isKube: true, vaultIsZvol: false, want: true},
		{name: "k native zvol vault", isKube: true, vaultIsZvol: true, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := vaultNeedsZvolMigration(tc.isKube, tc.vaultIsZvol); got != tc.want {
				t.Errorf("vaultNeedsZvolMigration(%t, %t) = %t, want %t",
					tc.isKube, tc.vaultIsZvol, got, tc.want)
			}
		})
	}
}

// fakeZFSOps is an in-memory zfsVaultOps: it tracks which datasets exist and
// which swap marker is recorded, and can fail any single operation, so the
// migration and recovery paths can be exercised without a pool.
type fakeZFSOps struct {
	datasets map[string]bool
	// zvols marks which of datasets are zvols rather than filesystems.
	zvols     map[string]bool
	marker    string
	availFree uint64
	vaultUsed uint64
	// fail maps an operation name to the error it returns; failNth limits that
	// to the n-th call of the operation (1-based, 0 means every call).
	fail    map[string]error
	failNth map[string]int
	calls   map[string]int
	log     []string
}

func newFakeZFSOps(datasets ...string) *fakeZFSOps {
	f := &fakeZFSOps{
		datasets:  make(map[string]bool),
		zvols:     make(map[string]bool),
		availFree: 100 << 30,
		vaultUsed: 1 << 30,
		fail:      make(map[string]error),
		failNth:   make(map[string]int),
		calls:     make(map[string]int),
	}
	for _, d := range datasets {
		f.datasets[d] = true
	}
	return f
}

func (f *fakeZFSOps) failOn(op string, nth int) {
	f.fail[op] = fmt.Errorf("injected %s failure", op)
	f.failNth[op] = nth
}

// call records an invocation and returns the injected error if this call is
// the one that should fail.
func (f *fakeZFSOps) call(op string, detail string) error {
	f.calls[op]++
	f.log = append(f.log, op+"("+detail+")")
	err, ok := f.fail[op]
	if !ok {
		return nil
	}
	if nth := f.failNth[op]; nth != 0 && nth != f.calls[op] {
		return nil
	}
	return err
}

func (f *fakeZFSOps) DatasetExist(name string) bool {
	return f.datasets[name]
}

func (f *fakeZFSOps) IsZvol(name string) (bool, error) {
	if err := f.call("IsZvol", name); err != nil {
		return false, err
	}
	return f.zvols[name], nil
}

func (f *fakeZFSOps) CreateVaultZvol(name, _ string, _ bool, _ uint64) error {
	if err := f.call("CreateVaultZvol", name); err != nil {
		return err
	}
	f.datasets[name] = true
	f.zvols[name] = true
	return nil
}

func (f *fakeZFSOps) CreateEtcdZvol(name, _ string, _ bool) error {
	if err := f.call("CreateEtcdZvol", name); err != nil {
		return err
	}
	f.datasets[name] = true
	f.zvols[name] = true
	return nil
}

func (f *fakeZFSOps) RenameDataset(oldName, newName string) error {
	if err := f.call("RenameDataset", oldName+"->"+newName); err != nil {
		return err
	}
	delete(f.datasets, oldName)
	f.datasets[newName] = true
	if f.zvols[oldName] {
		delete(f.zvols, oldName)
		f.zvols[newName] = true
	}
	return nil
}

func (f *fakeZFSOps) DestroyDataset(name string) error {
	if err := f.call("DestroyDataset", name); err != nil {
		return err
	}
	delete(f.datasets, name)
	delete(f.zvols, name)
	return nil
}

func (f *fakeZFSOps) UnmountDataset(name string) error {
	return f.call("UnmountDataset", name)
}

func (f *fakeZFSOps) AvailableBytes(name string) (uint64, error) {
	if err := f.call("AvailableBytes", name); err != nil {
		return 0, err
	}
	return f.availFree, nil
}

func (f *fakeZFSOps) UsedBytes(name string) (uint64, error) {
	if err := f.call("UsedBytes", name); err != nil {
		return 0, err
	}
	return f.vaultUsed, nil
}

func (f *fakeZFSOps) FormatStagingZvol(name string) error {
	return f.call("FormatStagingZvol", name)
}

func (f *fakeZFSOps) MountStaging(name string) (string, error) {
	if err := f.call("MountStaging", name); err != nil {
		return "", err
	}
	return vaultMigrateMountpoint, nil
}

func (f *fakeZFSOps) UnmountStaging(mountpoint string) error {
	return f.call("UnmountStaging", mountpoint)
}

func (f *fakeZFSOps) CopyTree(srcDir, dstDir string) error {
	return f.call("CopyTree", srcDir+"->"+dstDir)
}

func (f *fakeZFSOps) MountVaultZvol(name string) error {
	return f.call("MountVaultZvol", name)
}

func (f *fakeZFSOps) MarkSwapReady(stagingDataset string) error {
	if err := f.call("MarkSwapReady", stagingDataset); err != nil {
		return err
	}
	f.marker = stagingDataset
	return nil
}

func (f *fakeZFSOps) SwapMarkedDataset() (string, error) {
	if err := f.call("SwapMarkedDataset", ""); err != nil {
		return "", err
	}
	return f.marker, nil
}

func (f *fakeZFSOps) ClearSwapMarker() error {
	if err := f.call("ClearSwapMarker", ""); err != nil {
		return err
	}
	f.marker = ""
	return nil
}

// testZFSHandler builds a handler on the EVE-k flavor, the one that runs the
// migration. testZFSHandlerKvm builds the EVE-kvm side, which only ever
// recovers from a migration another flavor started.
func testZFSHandler(ops zfsVaultOps) *ZFSHandler {
	return newTestZFSHandler(ops, true)
}

func testZFSHandlerKvm(ops zfsVaultOps) *ZFSHandler {
	return newTestZFSHandler(ops, false)
}

func newTestZFSHandler(ops zfsVaultOps, zvolVault bool) *ZFSHandler {
	return &ZFSHandler{
		log:       base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234),
		ops:       ops,
		zvolVault: &zvolVault,
	}
}

const (
	testVault   = "persist/vault"
	testStaging = testVault + vaultStagingSuffix
	testBackup  = testVault + vaultBackupSuffix
)

// TestPlanVaultMigrationRecovery covers the decision taken over the datasets a
// vault migration can leave behind. The load-bearing case is a staging dataset
// with the vault absent and no swap recorded: the copy may be partial, so it
// must be discarded rather than promoted.
func TestPlanVaultMigrationRecovery(t *testing.T) {
	tests := []struct {
		name          string
		vaultExists   bool
		vaultIsZvol   bool
		stagingExists bool
		backupExists  bool
		swapStaged    bool
		committed     bool
		kvm           bool
		want          vaultMigrationRecovery
	}{
		{name: "nothing left over", vaultExists: true, vaultIsZvol: true,
			want: vaultMigrationNoop},
		// The parked kvm vault holds the app-volume zvols EVE-k rolls into PVCs,
		// so it outlives the commit; volumemgr drains it.
		{name: "migrated vault in place, staging left over", vaultExists: true,
			vaultIsZvol: true, stagingExists: true, backupExists: true, swapStaged: true,
			want: vaultMigrationKeepParked},
		{name: "migrated vault in place, kvm vault parked", vaultExists: true,
			vaultIsZvol: true, backupExists: true, want: vaultMigrationKeepParked},
		{name: "committed EVE-k keeps the parked kvm vault", vaultExists: true,
			vaultIsZvol: true, backupExists: true, committed: true,
			want: vaultMigrationKeepParked},
		// A reboot before the EVE-k partition is committed boots EVE-kvm, which
		// cannot mount the migrated zvol.
		{name: "kvm falls back after a completed swap", vaultExists: true,
			vaultIsZvol: true, backupExists: true, kvm: true,
			want: vaultMigrationRevertSwap},
		{name: "committed kvm reverts a completed swap", vaultExists: true,
			vaultIsZvol: true, backupExists: true, committed: true, kvm: true,
			want: vaultMigrationRevertSwap},
		// A fresh filesystem vault sitting over the swap window, as an EVE
		// version without this recovery leaves behind: the only copies of the
		// contents are the datasets the migration left.
		{name: "fresh kvm vault beside an interrupted swap", vaultExists: true,
			stagingExists: true, backupExists: true, swapStaged: true,
			want: vaultMigrationKeepLeftovers},
		{name: "fresh kvm vault beside a backup alone", vaultExists: true,
			backupExists: true, want: vaultMigrationKeepLeftovers},
		// No parked backup: nothing was renamed aside, so the vault in place is
		// the source and the staging zvol is debris from an attempt that never
		// reached the swap.
		{name: "fs vault beside stale staging debris", vaultExists: true,
			stagingExists: true, want: vaultMigrationDropLeftovers},
		// A committed partition ends the fallback: the device is not going back to
		// the other flavor, so both datasets are only holding pool space. This is
		// what gives the kept state an exit instead of leaving it forever.
		{name: "committed partition drops a kept fallback", vaultExists: true,
			stagingExists: true, backupExists: true, swapStaged: true, committed: true,
			want: vaultMigrationDropLeftovers},
		{name: "committed partition drops a lone backup", vaultExists: true,
			backupExists: true, committed: true, want: vaultMigrationDropLeftovers},
		{name: "swap interrupted between the renames", stagingExists: true,
			backupExists: true, swapStaged: true, want: vaultMigrationFinishSwap},
		{name: "swap interrupted, backup already destroyed", stagingExists: true,
			swapStaged: true, want: vaultMigrationFinishSwap},
		{name: "partial copy, pre-migration vault still available",
			stagingExists: true, backupExists: true,
			want: vaultMigrationRestoreBackup},
		{name: "partial copy, vault destroyed by the caller",
			stagingExists: true, want: vaultMigrationDropLeftovers},
		{name: "only the pre-migration vault survives", backupExists: true,
			want: vaultMigrationRestoreBackup},
		{name: "no datasets at all", want: vaultMigrationNoop},
		// EVE-kvm boots into the swap window whenever the upgrade to EVE-k
		// fails, and it can neither mount nor promote the staging zvol.
		{name: "kvm falls back inside the swap window", stagingExists: true,
			backupExists: true, swapStaged: true, kvm: true,
			want: vaultMigrationRestoreBackup},
		{name: "kvm with only the pre-migration vault", backupExists: true,
			kvm: true, want: vaultMigrationRestoreBackup},
		{name: "kvm with a partial copy and no backup", stagingExists: true,
			kvm: true, want: vaultMigrationDropLeftovers},
		// A committed kvm partition must not reclaim the parked vault: the
		// fresh vault EVE-kvm made is empty and the contents are in the backup.
		{name: "committed kvm keeps the parked vault", vaultExists: true,
			stagingExists: true, backupExists: true, swapStaged: true,
			committed: true, kvm: true, want: vaultMigrationKeepLeftovers},
		{name: "kvm drops staging debris beside its vault", vaultExists: true,
			stagingExists: true, committed: true, kvm: true,
			want: vaultMigrationDropLeftovers},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := planVaultMigrationRecovery(tc.vaultExists, tc.vaultIsZvol,
				tc.stagingExists, tc.backupExists, tc.swapStaged, tc.committed, !tc.kvm)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestRecoverInterruptedVaultMigrationDropsPartialCopy covers the path through
// vaultmgr that destroys the vault and sets up a fresh one after receiving no
// key from the controller: a staging zvol left by a failed migration must not
// be renamed into place as the vault, since its copy may be partial.
func TestRecoverInterruptedVaultMigrationDropsPartialCopy(t *testing.T) {
	ops := newFakeZFSOps(testStaging)
	h := testZFSHandler(ops)

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.False(t, ops.datasets[testVault], "partial copy promoted to vault")
	assert.False(t, ops.datasets[testStaging], "partial copy left behind")
	assert.Empty(t, ops.marker)
}

// TestRecoverInterruptedVaultMigration covers the remaining leftover states.
func TestRecoverInterruptedVaultMigration(t *testing.T) {
	tests := []struct {
		name        string
		datasets    []string
		vaultIsZvol bool
		marker      string
		wantVault   bool
		wantBackup  bool
	}{
		{
			name:       "swap interrupted between the renames",
			datasets:   []string{testStaging, testBackup},
			marker:     testStaging,
			wantVault:  true,
			wantBackup: true,
		},
		{
			name:      "swap interrupted, backup already destroyed",
			datasets:  []string{testStaging},
			marker:    testStaging,
			wantVault: true,
		},
		{
			name:      "only the pre-migration vault survives",
			datasets:  []string{testBackup},
			wantVault: true,
		},
		{
			name:        "migrated vault in place, swap cleanup interrupted",
			datasets:    []string{testVault, testBackup},
			vaultIsZvol: true,
			marker:      testStaging,
			wantVault:   true,
			wantBackup:  true,
		},
		{
			name:      "no leftovers",
			datasets:  []string{testVault},
			wantVault: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeZFSOps(tc.datasets...)
			ops.zvols[testVault] = tc.vaultIsZvol
			ops.marker = tc.marker
			h := testZFSHandler(ops)

			require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

			assert.Equal(t, tc.wantVault, ops.datasets[testVault])
			assert.False(t, ops.datasets[testStaging], "staging dataset left behind")
			assert.Equal(t, tc.wantBackup, ops.datasets[testBackup])
			assert.Empty(t, ops.marker)
		})
	}
}

// TestRecoverRestoresTheVaultOnKvm covers the boot that follows an upgrade to
// EVE-k whose vault swap was cut by power loss: the fallback runs EVE-kvm,
// which finds no vault. The completed copy is a zvol it cannot mount, so the
// pre-migration filesystem vault is what has to come back -- and it has to come
// back before anything mistakes the absent vault for a fresh install.
func TestRecoverRestoresTheVaultOnKvm(t *testing.T) {
	ops := newFakeZFSOps(testStaging, testBackup)
	ops.zvols[testStaging] = true // the completed copy
	ops.marker = testStaging      // the swap was pending when power went
	h := testZFSHandlerKvm(ops)

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.True(t, ops.datasets[testVault], "the vault was not restored")
	assert.False(t, ops.zvols[testVault], "EVE-kvm was left a zvol vault")
	assert.False(t, ops.datasets[testStaging], "staging dataset left behind")
	assert.False(t, ops.datasets[testBackup], "backup dataset left behind")
	assert.Empty(t, ops.marker)
}

// TestRecoverKeepsTheParkedVaultOnCommittedKvm covers an EVE-kvm device that
// arrives with a fresh vault over the swap window, as an EVE version without
// this recovery leaves behind. EVE-kvm never migrates, so the vault in place
// cannot be the migrated one however settled the partition is, and the parked
// dataset holds the only copy of the contents.
func TestRecoverKeepsTheParkedVaultOnCommittedKvm(t *testing.T) {
	ops := newFakeZFSOps(testVault, testStaging, testBackup)
	ops.zvols[testStaging] = true
	ops.marker = testStaging
	h := testZFSHandlerKvm(ops)
	h.options.CurrentPartitionCommitted = true

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.True(t, ops.datasets[testBackup], "the parked vault was destroyed")
	assert.True(t, ops.datasets[testStaging], "the completed copy was destroyed")
	assert.Equal(t, testStaging, ops.marker, "the swap record was cleared")
}

// TestRecoverKeepsLeftoversBesideAFreshVault covers an EVE-k boot that finds a
// fresh filesystem vault over the swap window, as an EVE version without this
// recovery leaves behind: the migration datasets hold the only copies of the
// contents, and recovery must not destroy them.
func TestRecoverKeepsLeftoversBesideAFreshVault(t *testing.T) {
	ops := newFakeZFSOps(testVault, testStaging, testBackup)
	ops.zvols[testStaging] = true // the completed copy
	ops.marker = testStaging      // the swap was pending when power went
	h := testZFSHandler(ops)

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.True(t, ops.datasets[testStaging], "the completed copy was destroyed")
	assert.True(t, ops.datasets[testBackup], "the pre-migration vault was destroyed")
	assert.Equal(t, testStaging, ops.marker, "the swap record was cleared, losing the only record of the pending swap")
	assert.Equal(t, 0, ops.calls["DestroyDataset"], "recovery destroyed a dataset")
}

// TestMigrateVaultFsToZvolDropsCreatedZvolsOnError covers the cleanup of the
// zvols the migration creates when it fails after creating them. Left behind,
// the staging zvol holds up to the pool's free space and the etcd zvol its
// configured size, and a fallback boot to EVE-kvm has no migration code to
// reclaim either.
func TestMigrateVaultFsToZvolDropsCreatedZvolsOnError(t *testing.T) {
	// Each entry fails one operation of the migration, in the order the
	// migration performs them. nth selects which call of that operation fails,
	// since the swap calls some of them more than once.
	tests := []struct {
		name string
		op   string
		nth  int
	}{
		{name: "create staging zvol", op: "CreateVaultZvol"},
		{name: "format", op: "FormatStagingZvol"},
		{name: "mount staging", op: "MountStaging"},
		{name: "copy", op: "CopyTree"},
		{name: "unmount staging", op: "UnmountStaging"},
		{name: "record swap", op: "MarkSwapReady"},
		{name: "unmount source vault", op: "UnmountDataset", nth: 1},
		{name: "rename vault to backup", op: "RenameDataset", nth: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeZFSOps(testVault)
			ops.failOn(tc.op, tc.nth)
			h := testZFSHandler(ops)

			err := h.migrateVaultFsToZvol(testVault, "/run/key", true)

			assert.Error(t, err)
			assert.False(t, ops.datasets[testStaging], "staging zvol left behind")
			assert.False(t, ops.datasets[types.EtcdZvol], "etcd zvol left behind")
			assert.Empty(t, ops.marker, "swap marker left behind")
			assert.True(t, ops.datasets[testVault], "source vault lost")
		})
	}
}

// TestMigrateVaultFsToZvolKeepsPreexistingEtcdZvol covers the other side of
// that cleanup: it takes only the etcd zvol this attempt created. One already
// on the pool is the device's etcd storage, and a failed migration is no
// reason to destroy it.
func TestMigrateVaultFsToZvolKeepsPreexistingEtcdZvol(t *testing.T) {
	ops := newFakeZFSOps(testVault, types.EtcdZvol)
	ops.zvols[types.EtcdZvol] = true
	ops.failOn("CopyTree", 0)
	h := testZFSHandler(ops)

	err := h.migrateVaultFsToZvol(testVault, "/run/key", true)

	assert.Error(t, err)
	assert.True(t, ops.datasets[types.EtcdZvol], "an etcd zvol the migration did not create was destroyed")
	assert.Equal(t, 0, ops.calls["CreateEtcdZvol"])
	assert.False(t, ops.datasets[testStaging], "staging zvol left behind")
}

// TestRecoverDropsLeftoversOnceCommitted covers the exit from the kept state:
// with the running partition committed the device cannot revert, so the
// pre-migration vault has nothing to fall back to and both datasets go.
func TestRecoverDropsLeftoversOnceCommitted(t *testing.T) {
	ops := newFakeZFSOps(testVault, testStaging, testBackup)
	ops.zvols[testStaging] = true
	ops.marker = testStaging
	h := testZFSHandler(ops)
	h.options.CurrentPartitionCommitted = true

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.False(t, ops.datasets[testStaging], "the staging zvol was kept after the partition was committed")
	assert.False(t, ops.datasets[testBackup], "the pre-migration vault was kept after the partition was committed")
	assert.Empty(t, ops.marker, "the swap record outlived the datasets it names")
}

// TestMigrateRefusesOverAForeignVault covers the migration's own entry cleanup,
// which drops the migration datasets before copying. On a device that fell back
// to EVE-kvm inside the swap window the vault in place is the fresh one kvm
// made, so dropping them would destroy the contents and then migrate an empty
// vault over the top. The migration has to decline instead.
func TestMigrateRefusesOverAForeignVault(t *testing.T) {
	ops := newFakeZFSOps(testVault, testStaging, testBackup)
	ops.zvols[testStaging] = true
	ops.marker = testStaging
	h := testZFSHandler(ops)

	err := h.migrateVaultFsToZvol(testVault, "/run/key", true)

	assert.ErrorContains(t, err, "refusing to migrate")
	assert.True(t, ops.datasets[testStaging], "the completed copy was destroyed")
	assert.True(t, ops.datasets[testBackup], "the pre-migration vault was destroyed")
	assert.Equal(t, 0, ops.calls["DestroyDataset"])
	assert.Equal(t, 0, ops.calls["CopyTree"], "the migration copied over a foreign vault")
}

// TestMigrateVaultFsToZvolRestoresVaultOnFailedSwap covers a failure of the
// second rename: the vault must not be left absent, since EVE-kvm has no
// recovery path and would create an empty vault over it on a fallback boot.
func TestMigrateVaultFsToZvolRestoresVaultOnFailedSwap(t *testing.T) {
	ops := newFakeZFSOps(testVault)
	ops.failOn("RenameDataset", 2)
	h := testZFSHandler(ops)

	err := h.migrateVaultFsToZvol(testVault, "/run/key", true)

	assert.Error(t, err)
	assert.True(t, ops.datasets[testVault], "vault left absent after a failed swap")
	assert.False(t, ops.datasets[testBackup])
	assert.False(t, ops.datasets[testStaging], "staging zvol left behind")
	assert.Empty(t, ops.marker)
}

// TestMigrateVaultFsToZvolDeclinedLeavesNothing covers a migration declined
// for lack of free space: neither the staging zvol nor the etcd zvol may be
// created, since every following boot retries and a fallback to EVE-kvm keeps
// whatever was left.
func TestMigrateVaultFsToZvolDeclinedLeavesNothing(t *testing.T) {
	ops := newFakeZFSOps(testVault)
	ops.availFree = 1 << 30
	ops.vaultUsed = 8 << 30
	h := testZFSHandler(ops)

	err := h.migrateVaultFsToZvol(testVault, "/run/key", true)

	assert.ErrorContains(t, err, "insufficient free space")
	assert.False(t, ops.datasets[testStaging])
	assert.False(t, ops.datasets[types.EtcdZvol])
}

// TestMigrateVaultFsToZvolSwap covers the successful migration: the staging
// zvol ends up as the vault, the pre-migration vault stays parked with the app
// zvols EVE-k carries into PVCs, and the swap marker is cleared so that a
// later leftover is not mistaken for a complete copy.
func TestMigrateVaultFsToZvolSwap(t *testing.T) {
	ops := newFakeZFSOps(testVault)
	h := testZFSHandler(ops)

	require.NoError(t, h.migrateVaultFsToZvol(testVault, "/run/key", true))

	assert.True(t, ops.datasets[testVault])
	assert.True(t, ops.datasets[types.EtcdZvol])
	assert.False(t, ops.datasets[testStaging])
	assert.True(t, ops.datasets[testBackup], "the parked kvm vault was destroyed")
	assert.Empty(t, ops.marker)
	assert.Equal(t, 1, ops.calls["MountVaultZvol"])
}

// TestParkedVaultDatasetName covers that the dataset the migration parks is
// the one csihandler and volumemgr look for the kvm app-volume zvols in.
func TestParkedVaultDatasetName(t *testing.T) {
	assert.Equal(t, types.SealedDataset+vaultBackupSuffix, types.KvmParkedSealedDataset)
}

// TestRecoverRevertsACompletedSwapOnKvm covers a fallback to EVE-kvm after the
// swap completed: the migrated zvol vault is one EVE-kvm cannot mount, so the
// parked filesystem vault goes back in place along with its app zvols, and the
// etcd zvol created for EVE-k goes away.
func TestRecoverRevertsACompletedSwapOnKvm(t *testing.T) {
	ops := newFakeZFSOps(testVault, testBackup, types.EtcdZvol)
	ops.zvols[testVault] = true
	h := testZFSHandlerKvm(ops)

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.True(t, ops.datasets[testVault], "the vault was not restored")
	assert.False(t, ops.zvols[testVault], "EVE-kvm was left a zvol vault")
	assert.False(t, ops.datasets[testBackup], "the parked vault was not moved back")
	assert.False(t, ops.datasets[types.EtcdZvol], "the etcd zvol was left behind")
	assert.Empty(t, ops.marker)
}

// TestRecoverRevertRetriesAfterAFailedRename covers a revert cut before its
// rename: the next boot finds no vault beside the parked one and restores it.
func TestRecoverRevertRetriesAfterAFailedRename(t *testing.T) {
	ops := newFakeZFSOps(testVault, testBackup)
	ops.zvols[testVault] = true
	ops.failOn("RenameDataset", 1)
	h := testZFSHandlerKvm(ops)

	require.Error(t, h.recoverInterruptedVaultMigration(testVault))
	assert.False(t, ops.datasets[testVault])
	assert.True(t, ops.datasets[testBackup], "the parked vault was destroyed")

	delete(ops.fail, "RenameDataset")
	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))
	assert.True(t, ops.datasets[testVault], "the vault was not restored")
	assert.False(t, ops.zvols[testVault])
	assert.False(t, ops.datasets[testBackup])
}

// TestRecoverKeepsTheParkedVaultOnEveK covers an EVE-k boot after the swap:
// staging leftovers go, the parked kvm vault stays for volumemgr to drain.
func TestRecoverKeepsTheParkedVaultOnEveK(t *testing.T) {
	ops := newFakeZFSOps(testVault, testStaging, testBackup)
	ops.zvols[testVault] = true
	ops.marker = testStaging
	h := testZFSHandler(ops)
	h.options.CurrentPartitionCommitted = true

	require.NoError(t, h.recoverInterruptedVaultMigration(testVault))

	assert.True(t, ops.zvols[testVault])
	assert.False(t, ops.datasets[testStaging], "staging dataset left behind")
	assert.True(t, ops.datasets[testBackup], "the parked kvm vault was destroyed")
	assert.Empty(t, ops.marker)
}

// TestRemoveDefaultVaultDropsMigrationLeftovers covers that removing the vault
// takes its migration datasets with it, so the fresh vault set up next is not
// handed a leftover staging zvol.
func TestRemoveDefaultVaultDropsMigrationLeftovers(t *testing.T) {
	staging := types.SealedDataset + vaultStagingSuffix
	backup := types.SealedDataset + vaultBackupSuffix
	ops := newFakeZFSOps(types.SealedDataset, staging, backup)
	ops.marker = staging
	h := testZFSHandler(ops)

	require.NoError(t, h.RemoveDefaultVault())

	assert.False(t, ops.datasets[types.SealedDataset])
	assert.False(t, ops.datasets[staging])
	assert.False(t, ops.datasets[backup])
	assert.Empty(t, ops.marker)
}

// TestVaultSwapMarker covers the on-disk swap marker: it must read back the
// dataset it names, report an empty name when absent, and tolerate being
// cleared twice.
func TestVaultSwapMarker(t *testing.T) {
	saved := vaultSwapMarkerFile
	vaultSwapMarkerFile = filepath.Join(t.TempDir(), "status", "vault-migration-swap")
	defer func() { vaultSwapMarkerFile = saved }()

	ops := realZFSVaultOps{log: base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)}

	marked, err := ops.SwapMarkedDataset()
	require.NoError(t, err)
	assert.Empty(t, marked)

	require.NoError(t, ops.MarkSwapReady(testStaging))
	marked, err = ops.SwapMarkedDataset()
	require.NoError(t, err)
	assert.Equal(t, testStaging, marked)

	require.NoError(t, ops.ClearSwapMarker())
	marked, err = ops.SwapMarkedDataset()
	require.NoError(t, err)
	assert.Empty(t, marked)
	require.NoError(t, ops.ClearSwapMarker())
}

// TestBlockDeviceState covers what MountVaultZvol's wait reports for the
// states a /dev/zvol path passes through around a dataset rename.
func TestBlockDeviceState(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "part1"), nil, 0o600))
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	assert.Equal(t, "missing", blockDeviceState(filepath.Join(dir, "absent")))
	assert.Equal(t, "a directory with 2 entries", blockDeviceState(dir))
	assert.Equal(t, "mode -rw-------", blockDeviceState(file))
	assert.Equal(t, "mode Dcrw-rw-rw-", blockDeviceState("/dev/null"))
	if fi, err := os.Stat("/dev/loop0"); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
		assert.Equal(t, "", blockDeviceState("/dev/loop0"))
	}
}
