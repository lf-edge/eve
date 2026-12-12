// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetpm

import (
	"bytes"
	"math"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// pcrIndexDebug is the debug PCR, which PCR_Reset clears from locality 0.
const pcrIndexDebug = 16

// useUnmeasuredFirmware makes the simulator look like a TPM whose firmware did
// no measured boot. PCRs 0 and 4 cannot be reset and earlier tests extend them,
// so the firmware anchor check is pointed at the resettable debug PCR, which is
// then cleared. The SHA-256 bank is marked supported, as on such a platform.
func useUnmeasuredFirmware(t *testing.T) {
	t.Helper()
	savedPCRs, savedBank, savedFw := criticalFirmwarePCRs, pcrBank256Status, firmwarePCRsStatus
	t.Cleanup(func() {
		criticalFirmwarePCRs, pcrBank256Status, firmwarePCRsStatus = savedPCRs, savedBank, savedFw
	})
	criticalFirmwarePCRs = []int{pcrIndexDebug}
	pcrBank256Status = PCRBank256StatusSupported
	firmwarePCRsStatus = firmwarePCRsUnknown

	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		t.Fatalf("OpenTPM failed: %v", err)
	}
	defer rw.Close()
	if err := tpm2.PCRReset(rw, tpmutil.Handle(pcrIndexDebug)); err != nil {
		t.Fatalf("PCRReset(%d) failed: %v", pcrIndexDebug, err)
	}
}

func TestDiskKeySealingSupportedFollowsFirmwarePCRs(t *testing.T) {
	if !SimTpmAvailable() {
		t.Skip("TPM is not available, skipping the test.")
	}
	useUnmeasuredFirmware(t)

	sealable, err := DiskKeySealingSupported(logger)
	if err != nil {
		t.Fatalf("DiskKeySealingSupported failed: %v", err)
	}
	if sealable {
		t.Fatalf("DiskKeySealingSupported reports sealing supported with unextended firmware PCRs")
	}
	if err := SealDiskKey(logger, []byte("secret"), DefaultDiskKeySealingPCRs); err == nil {
		t.Fatalf("SealDiskKey sealed against unextended firmware PCRs")
	}

	extendFirmwareAnchorPCRs(t)
	sealable, err = DiskKeySealingSupported(logger)
	if err != nil {
		t.Fatalf("DiskKeySealingSupported failed: %v", err)
	}
	if !sealable {
		t.Fatalf("DiskKeySealingSupported reports sealing unsupported with extended firmware PCRs")
	}
}

// Firmware that does no measured boot must not leave the vault without a key:
// FetchSealedVaultKey falls back to the legacy key and seals nothing.
func TestFetchSealedVaultKeyUsesLegacyKeyOnUnmeasuredFirmware(t *testing.T) {
	if !SimTpmAvailable() {
		t.Skip("TPM is not available, skipping the test.")
	}
	if err := WipeOutStaleSealedKeyIfAny(); err != nil {
		t.Fatalf("WipeOutStaleSealedKeyIfAny failed: %v", err)
	}
	useUnmeasuredFirmware(t)
	want := writeTestLegacyDiskKey(t)

	got, err := FetchSealedVaultKey(logger)
	if err != nil {
		t.Fatalf("FetchSealedVaultKey failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("FetchSealedVaultKey did not return the legacy disk key")
	}
	sealed, err := diskKeyPresent(logger, TpmSealedDiskPrivHdl, "sealed")
	if err != nil {
		t.Fatalf("diskKeyPresent failed: %v", err)
	}
	if sealed {
		t.Fatalf("FetchSealedVaultKey sealed a disk key against unextended firmware PCRs")
	}
}

// A disk key sealed before the firmware PCRs were checked must still unseal,
// or the vault it encrypts is lost.
func TestFetchSealedVaultKeyUnsealsExistingKeyOnUnmeasuredFirmware(t *testing.T) {
	if !SimTpmAvailable() {
		t.Skip("TPM is not available, skipping the test.")
	}
	want := sealTestDiskKey(t)
	useUnmeasuredFirmware(t)

	got, err := FetchSealedVaultKey(logger)
	if err != nil {
		t.Fatalf("FetchSealedVaultKey failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("FetchSealedVaultKey did not return the sealed disk key")
	}
}

// A TPM that cannot read the firmware PCRs must yield an error, never the
// answer "unmeasured", which would leave the vault unencrypted for good.
func TestDiskKeySealingSupportedFailsOnPersistentTPMError(t *testing.T) {
	if !SimTpmAvailable() {
		t.Skip("TPM is not available, skipping the test.")
	}
	useUnmeasuredFirmware(t)
	extendFirmwareAnchorPCRs(t)

	tpm := startFaultyTPM(t, tpm2.CmdPCRRead, tpmRCFailure, math.MaxInt)
	useTPMPath(t, tpm.path)
	if sealable, err := DiskKeySealingSupported(logger); err == nil {
		t.Fatalf("DiskKeySealingSupported answered %t although the TPM never answered PCR_Read", sealable)
	}
	if firmwarePCRsStatus != firmwarePCRsUnknown {
		t.Fatalf("a TPM read error was cached as an answer")
	}

	TpmDevicePath = SimTpmPath
	sealable, err := DiskKeySealingSupported(logger)
	if err != nil {
		t.Fatalf("DiskKeySealingSupported failed: %v", err)
	}
	if !sealable {
		t.Fatalf("DiskKeySealingSupported reports sealing unsupported with extended firmware PCRs")
	}
}
