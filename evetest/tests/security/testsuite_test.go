// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"testing"

	"github.com/lf-edge/eve/evetest"
)

// TestSecuritySuite drives every device-security scenario in this package.
//
// Subtests
// --------
//   - TestAppArmorEnabled -- kernel AppArmor status flag.
//   - TestVCom -- vcomlink (TPM-over-vsock) request/response from inside a VM app.
//   - TestVComContainer -- the same from a container app, as root and unprivileged.
//   - TestAppVTPM -- per-app vTPM: the app's SWTPM instance runs unprivileged
//     with TPM-sealed state encryption, and the guest can consume the TPM.
//   - TestAppVTPMIdentitySurvivesReboots -- guest TPM NV identity across app
//     and device reboots.
//   - TestAppVTPMBackupRecoversPrimaryCorruption -- encrypted backup recovery.
//   - TestAppVTPMProtectedFailurePreservesState -- fail closed on bad protected state.
//   - TestAppVTPMStartupRetryRecovery -- recover from a timed-out launch with the same TPM state.
//   - TestAppVTPMCorruptStateRetention -- preserve bad bytes, reset, and prune archives.
//   - TestAppVTPMIsolation -- two apps have separate state and purge boundaries.
//   - TestAppVTPMProtectedKeyPath -- SHA256 mode and AppArmor access.
//   - TestAppVTPMLegacyKeyWithoutSHA256 -- NV-only mode on a no-SHA256 TPM.
//   - TestAppVTPMLogForwardingAndRotation -- real guest logging and bounded rotation.
//   - TestAppVTPMLegacyToPCRMigration -- upgrade from a legacy-key fixture.
//   - TestControllerSigningCertChange -- rotation of the controller certificate
//     signing API responses; device must recover config processing on its own.
//   - TestControllerEncryptCertChange -- rotation of the controller ECDH
//     certificate; object-encrypted configuration must be migrated and survive.
//   - TestVaultUnlockNeedsAttestation -- a kernel command line change locks the
//     vault until the controller accepts the new PCRs in attestation; the
//     controller-key unlock then re-seals to them.
//   - TestConsoleDefaultKeptAcrossReboot -- the controller's default (false)
//     for debug.enable.console closes the console of an onboarded device and
//     is not lost on a reboot with an unchanged configuration.
//   - TestCmdlineGettyRevokedByController -- a getty started by init because
//     getty is on the kernel command line is stopped by the controller's
//     setting; needs its own grub options and so its own device.
//   - TestVaultKeyModeRecovery -- the vault still opens when the file recording
//     which key derivation it was created with names the wrong one; run once per
//     /persist filesystem, since ext4 and ZFS are separate vault handlers.
//   - TestVaultWithoutControllerKey -- the TPM will not unseal the vault key
//     (PCRs changed) and the controller has no copy of it: a controller that
//     lost the key must not cost the device its data (the vault stays locked
//     until the key is back), while a device that never escrowed recreates its
//     empty vault; run once per /persist filesystem.
//
// Helper layout
// -------------
// helpers_test.go holds the constants and helpers shared by the whole package.
// The other helper files are named for the state they observe:
//
//	vault_helpers_test.go        the state the vault key depends on: whether
//	                             the vault is open, how it was unlocked, what
//	                             vaultmgr logged, the CONFIG partition and the
//	                             key escrow
//	attestation_helpers_test.go  the PCRs the device quotes, the controller's
//	                             verdict on them, and the UEFI variable that
//	                             changes the kernel command line
//	vtpm_helpers_test.go         per-app vTPM state
func TestSecuritySuite(test *testing.T) {
	evetest.Init(test)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestAppArmorEnabled,
		},
		evetest.TestCase{
			Test: TestVCom,
		},
		evetest.TestCase{Test: TestVComContainer},
		evetest.TestCase{
			Test: TestAppVTPM,
		},
		evetest.TestCase{Test: TestAppVTPMIdentitySurvivesReboots},
		evetest.TestCase{Test: TestAppVTPMBackupRecoversPrimaryCorruption},
		evetest.TestCase{Test: TestAppVTPMProtectedFailurePreservesState},
		evetest.TestCase{Test: TestAppVTPMStartupRetryRecovery},
		evetest.TestCase{Test: TestAppVTPMCorruptStateRetention},
		evetest.TestCase{Test: TestAppVTPMIsolation},
		evetest.TestCase{Test: TestAppVTPMProtectedKeyPath},
		evetest.TestCase{Test: TestAppVTPMLegacyKeyWithoutSHA256},
		evetest.TestCase{Test: TestAppVTPMLogForwardingAndRotation},
		evetest.TestCase{Test: TestAppVTPMLegacyToPCRMigration},
		evetest.TestCase{
			Test: TestControllerSigningCertChange,
		},
		evetest.TestCase{
			Test: TestControllerEncryptCertChange,
		},
		evetest.TestCase{
			Test: TestVaultUnlockNeedsAttestation,
		},
		evetest.TestCase{
			Test: TestConsoleDefaultKeptAcrossReboot,
		},
		// Boots with set_getty in /config/grub.cfg, which the device above
		// does not, so the framework recreates the device for it.
		evetest.TestCase{
			Test: TestCmdlineGettyRevokedByController,
		},
		// Last: the filesystem is part of the device requirements, so neither
		// variant can share the device the tests above reuse, and their
		// placement relative to those does not affect that reuse.
		evetest.TestCase{
			Test: TestVaultKeyModeRecovery,
			Variants: []evetest.TestVariant{
				{
					Name: "TestVaultKeyModeRecoveryOnExt4",
					Parameters: []evetest.TestParameterValue{
						{
							Key:   evetest.FilesystemParameterKey,
							Value: evetest.FilesystemEXT4,
						},
					},
				},
				{
					Name: "TestVaultKeyModeRecoveryOnZFS",
					Parameters: []evetest.TestParameterValue{
						{
							Key:   evetest.FilesystemParameterKey,
							Value: evetest.FilesystemZFS,
						},
					},
				},
			},
		},
		evetest.TestCase{
			Test: TestVaultWithoutControllerKey,
			Variants: []evetest.TestVariant{
				{
					Name: "TestVaultWithoutControllerKeyOnExt4",
					Parameters: []evetest.TestParameterValue{
						{
							Key:   evetest.FilesystemParameterKey,
							Value: evetest.FilesystemEXT4,
						},
					},
				},
				{
					Name: "TestVaultWithoutControllerKeyOnZFS",
					Parameters: []evetest.TestParameterValue{
						{
							Key:   evetest.FilesystemParameterKey,
							Value: evetest.FilesystemZFS,
						},
					},
				},
			},
		},
	)
}
