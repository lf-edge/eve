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
//   - TestControllerSigningCertChange -- rotation of the controller certificate
//     signing API responses; device must recover config processing on its own.
//   - TestControllerEncryptCertChange -- rotation of the controller ECDH
//     certificate; object-encrypted configuration must be migrated and survive.
//   - TestConsoleDefaultKeptAcrossReboot -- the controller's default (false)
//     for debug.enable.console closes the console of an onboarded device and
//     is not lost on a reboot with an unchanged configuration.
//   - TestCmdlineGettyRevokedByController -- a getty started by init because
//     getty is on the kernel command line is stopped by the controller's
//     setting; needs its own grub options and so its own device.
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
		evetest.TestCase{
			Test: TestControllerSigningCertChange,
		},
		evetest.TestCase{
			Test: TestControllerEncryptCertChange,
		},
		evetest.TestCase{
			Test: TestConsoleDefaultKeptAcrossReboot,
		},
		// Boots with set_getty in /config/grub.cfg, which the device above
		// does not, so the framework recreates the device for it.
		evetest.TestCase{
			Test: TestCmdlineGettyRevokedByController,
		},
	)
}
