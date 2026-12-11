// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"errors"
	"os"
	"testing"

	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/stretchr/testify/assert"
)

var errTPMRead = errors.New("injected TPM read failure")

func setPCRBankProbe(t *testing.T, supported bool, err error) {
	t.Helper()
	saved := pcrBankSupported
	pcrBankSupported = func(*base.LogObject) (bool, error) { return supported, err }
	t.Cleanup(func() { pcrBankSupported = saved })
}

func TestVaultStatusPCRStatus(t *testing.T) {
	cases := []struct {
		name      string
		supported bool
		err       error
		want      info.PCRStatus
	}{
		{"bank present", true, nil, info.PCRStatus_PCR_ENABLED},
		{"bank absent", false, nil, info.PCRStatus_PCR_DISABLED},
		{"TPM unreadable", false, errTPMRead, info.PCRStatus_PCR_UNKNOWN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setPCRBankProbe(t, tc.supported, tc.err)

			ext4 := &Ext4Handler{log: testLog()}
			status := ext4.getVaultStatus("vault", t.TempDir(),
				info.DataSecAtRestStatus_DATASEC_AT_REST_DISABLED, "fscrypt is not in use")
			assert.Equal(t, tc.want, status.PCRStatus, "ext4")

			zfs := testZFSHandler(nil)
			status = zfs.getVaultStatus("vault", t.TempDir())
			assert.Equal(t, tc.want, status.PCRStatus, "zfs")
		})
	}
}

// When fscrypt status fails, an unreadable TPM must surface as an error, not as
// a missing SHA-256 bank.
func TestExt4VaultStatusFscryptFailureWithUnreadableTPM(t *testing.T) {
	if _, err := os.Stat(fsCryptPath); err == nil {
		t.Skipf("%s exists, so fscrypt status would run", fsCryptPath)
	}
	h := &Ext4Handler{log: testLog()}

	setPCRBankProbe(t, false, errTPMRead)
	status := h.getVaultStatus("vault", t.TempDir(),
		info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED, "")
	assert.Equal(t, info.DataSecAtRestStatus_DATASEC_AT_REST_ERROR, status.Status)
	assert.Contains(t, status.Error, errTPMRead.Error())
	assert.NotContains(t, status.Error, "No PCR-SHA256 bank")

	setPCRBankProbe(t, false, nil)
	status = h.getVaultStatus("vault", t.TempDir(),
		info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED, "")
	assert.Equal(t, info.DataSecAtRestStatus_DATASEC_AT_REST_DISABLED, status.Status)
	assert.Equal(t, "No PCR-SHA256 bank available", status.Error)
}

func setSealingProbe(t *testing.T, sealable bool, err error) {
	t.Helper()
	saved := diskKeySealingSupported
	diskKeySealingSupported = func(*base.LogObject) (bool, error) { return sealable, err }
	t.Cleanup(func() { diskKeySealingSupported = saved })
}

// With a SHA-256 bank but firmware that did no measured boot, the unencrypted
// vault is reported as disabled for that reason, and an unreadable TPM as an
// error.
func TestExt4VaultStatusUnmeasuredFirmware(t *testing.T) {
	if _, err := os.Stat(fsCryptPath); err == nil {
		t.Skipf("%s exists, so fscrypt status would run", fsCryptPath)
	}
	h := &Ext4Handler{log: testLog()}
	setPCRBankProbe(t, true, nil)

	setSealingProbe(t, false, nil)
	status := h.getVaultStatus("vault", t.TempDir(),
		info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED, "")
	assert.Equal(t, info.DataSecAtRestStatus_DATASEC_AT_REST_DISABLED, status.Status)
	assert.Equal(t, unmeasuredFirmwareReason, status.Error)
	assert.Equal(t, info.PCRStatus_PCR_ENABLED, status.PCRStatus)

	setSealingProbe(t, false, errTPMRead)
	status = h.getVaultStatus("vault", t.TempDir(),
		info.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED, "")
	assert.Equal(t, info.DataSecAtRestStatus_DATASEC_AT_REST_ERROR, status.Status)
	assert.Contains(t, status.Error, errTPMRead.Error())
}

// createVault leaves the vault unencrypted when the disk key cannot be sealed,
// and fails rather than guess when the TPM cannot be read.
func TestExt4CreateVaultNeedsSealing(t *testing.T) {
	if _, err := os.Stat(fsCryptPath); err == nil {
		t.Skipf("%s exists, so createVault would run fscrypt", fsCryptPath)
	}
	h := &Ext4Handler{log: testLog()}

	setSealingProbe(t, false, nil)
	assert.NoError(t, h.createVault(t.TempDir()))

	setSealingProbe(t, false, errTPMRead)
	assert.ErrorIs(t, h.createVault(t.TempDir()), errTPMRead)
}

func setTPMEnabled(t *testing.T, enabled bool) {
	t.Helper()
	saved := tpmEnabled
	tpmEnabled = func() bool { return enabled }
	t.Cleanup(func() { tpmEnabled = saved })
}

// A new ZFS vault is encrypted only when the TPM can seal its key, an existing
// one keeps what it was created with, and an unreadable TPM is an error.
func TestZFSVaultEncryption(t *testing.T) {
	cases := []struct {
		name       string
		tpm        bool
		exists     bool
		encrypted  bool
		bank       bool
		sealable   bool
		sealErr    error
		want       bool
		wantReason string
		wantErr    error
	}{
		{name: "no TPM", want: false, wantReason: "TPM is either absent or not in use"},
		{name: "new vault, sealable", tpm: true, bank: true, sealable: true, want: true},
		{name: "new vault, unmeasured firmware", tpm: true, bank: true,
			want: false, wantReason: unmeasuredFirmwareReason},
		{name: "new vault, no SHA-256 bank", tpm: true,
			want: false, wantReason: "No PCR-SHA256 bank available"},
		{name: "new vault, TPM unreadable", tpm: true, bank: true, sealErr: errTPMRead,
			wantErr: errTPMRead},
		{name: "encrypted vault, unmeasured firmware", tpm: true, exists: true, encrypted: true,
			bank: true, want: true},
		{name: "unencrypted vault, sealable", tpm: true, exists: true, bank: true, sealable: true,
			want: false, wantReason: "Vault was created without encryption"},
		{name: "unencrypted vault, unmeasured firmware", tpm: true, exists: true, bank: true,
			want: false, wantReason: unmeasuredFirmwareReason},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setTPMEnabled(t, tc.tpm)
			setPCRBankProbe(t, tc.bank, nil)
			setSealingProbe(t, tc.sealable, tc.sealErr)
			ops := newFakeZFSOps()
			if tc.exists {
				ops.datasets[testVault] = true
				ops.encrypted[testVault] = tc.encrypted
			}

			got, reason, err := testZFSHandler(ops).vaultEncryption(testVault)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantReason, reason)
		})
	}
}
