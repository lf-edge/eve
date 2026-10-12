// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestConsoleDefaultKeptAcrossReboot verifies that the controller's default
// for debug.enable.console - false, in effect whenever the item is absent -
// closes the console of an onboarded device and is not lost on a reboot
// (GHSA-88c8-jj7f-grqq, "the controller default is lost on reboot": the
// checkpointed config used to be parsed at boot with the pre-onboarding default
// of true, and an unchanged item list then never had the controller's default
// applied, so every reboot came up with a root autologin on the console until
// the controller's item list changed).
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP: a single management port is all the test
//     needs, and sharing the model with the rest of the suite keeps the device
//     reusable.
//
// Device configuration
// --------------------
//   - A single DHCP management port, no application. debug.enable.console is
//     deliberately left out (the framework normally sets it to true), as are
//     debug.enable.usb and debug.enable.vga, so the controller's defaults apply.
//     SSH access (debug.enable.ssh) stays on; it is how the device is inspected.
//
// Test phases
// -----------
//  1. Apply the configuration. The device booted without a controller and thus
//     with its console open (pillar's pre-onboarding default); the controller's
//     default must close it.
//  2. Reboot with the configuration unchanged. The console must stay closed for
//     the whole boot and the serial console must not show a getty being
//     started.
//  3. debug.enable.console=true opens the console at runtime (this also proves
//     that the test can tell an open console from a closed one).
//  4. Dropping the item closes it again: the item list changed, so the default
//     is applied.
//  5. Reboot once more with that configuration unchanged - the advisory's
//     device came up with the console open again on this boot - and check that
//     the console stays closed.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM).
func TestConsoleDefaultKeptAcrossReboot(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			WithTPM:           true,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	// Phase 1: the controller relies on its default.
	devConfig := consoleDefaultConfig()
	device.ApplyConfig(devConfig, true, true)
	evetest.Checkpoint("config-applied")
	expectConsoleClosed(t, device,
		"console still open after the controller's default applied")
	evetest.Checkpoint("console-closed")

	// Phase 2: reboot with the configuration unchanged.
	consoleBefore := consoleOutputLength(device)
	rebootDevice(t, device)
	evetest.Checkpoint("device-rebooted")
	expectConsoleStaysClosed(t, device,
		"console opened after a reboot with unchanged configuration")
	expectGettyOnConsole(t, device, consoleBefore, false)
	evetest.Checkpoint("console-closed-after-reboot")

	// Phase 3: the controller opens the console.
	device.ApplyConfig(withConsoleAccess(devConfig, true), true, true)
	expectConsoleOpen(t, device, "debug.enable.console=true did not open the console")
	evetest.Checkpoint("console-opened")

	// Phase 4: the controller drops the item again.
	device.ApplyConfig(devConfig, true, true)
	expectConsoleClosed(t, device,
		"console still open after the controller dropped debug.enable.console")
	evetest.Checkpoint("console-closed-again")

	// Phase 5: reboot again with the configuration unchanged.
	consoleBefore = consoleOutputLength(device)
	rebootDevice(t, device)
	evetest.Checkpoint("device-rebooted-again")
	expectConsoleStaysClosed(t, device,
		"console opened after the second reboot with unchanged configuration")
	expectGettyOnConsole(t, device, consoleBefore, false)
}
