// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Test that after a reboot the application that held a contended isolated core
// before the reboot gets it back, whatever the UUID order.

package apps_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestCPUPlacementRebootPrecedence verifies that a reboot does not take the CPUs
// of a running application away from it.
//
// After a reboot every application starts again, and the device decides anew
// which of them get the CPUs they ask for. Before, when two of them wanted the
// same isolated core, the tie was broken by UUID alone, which gave it to the
// same one on every boot, whatever ran before: an application the user started
// on that core, and that ran there until the reboot, lost it to one that was
// refused it before the reboot. The device has to keep its word instead: an
// application that held its resources before the reboot -- it was running, and
// the user did not stop it -- gets them first after the reboot. An application
// that was refused is not running and holds nothing, and neither does one the
// user stopped, even if it ran on that core before.
//
// The device is rebooted through the controller, as a device is rebooted in the
// field: zedagent then stops every application for the reboot, a stop for a
// device operation that must not end an application's hold on its resources
// the way a stop by the user does. A reboot from the shell skips that stop, so
// it would not test the path holders depend on.
//
// The two contenders are named by UUID order, the order that breaks a tie
// between applications with the same history (phase 2 relies on it): first
// sorts before second. The test sets up both histories with them: first
// holding the core (UUID order and history agree), then second holding it after
// first was stopped and started again (they disagree).
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- placement is not network dependent; one
//     mgmt+apps port is enough to run the apps and reach them over SSH.
//
// Device configuration
// --------------------
//   - The isolcpus device of TestCPUIsolatedPool (isolatedDevName, booted with
//     isolationGrubOptions): 8 CPUs, 2 threads per core, isolcpus=4-7, so two
//     whole isolated cores.
//   - SystemAdapter for eth0 (DHCP, mgmt+apps), local NI "local-ni".
//   - Three VM apps, each asking for one whole isolated core (2 vCPUs, policy
//     ISOLATED, pinned, both SMT threads as vCPUs). All three are deployed
//     inactive and given their roles by UUID order: the filler, which sorts
//     first, takes one isolated core; first and second contend for the other.
//     The filler has to sort first: every application activated is planned
//     together, so a filler sorting between the contenders would be in their
//     contest.
//
// Phases / assertions
// -------------------
//  1. filler-running: the filler runs on a whole isolated core, verified with
//     assertAppPlacement, which leaves exactly one whole isolated core free.
//  2. contest-decided: first and second are activated together. first runs on
//     the free isolated core, second is refused as INSUFFICIENT and does not
//     run. The filler keeps its core.
//  3. keep-verified: the device is rebooted through the controller. first,
//     which held the core, runs on it again and second is refused again:
//     history and UUID order agree.
//  4. contenders-stopped, second-running-alone, swap-verified: both
//     contenders are stopped and reported halted; second is started alone and
//     runs on the free isolated core; then first is started and is refused as
//     INSUFFICIENT, the core being held by second, which keeps running in the
//     same boot.
//  5. precedence-verified: the device is rebooted through the controller a
//     second time. second, which ran on the core until the reboot, runs on it
//     again, and first, refused before the reboot, is refused again: the UUID
//     order no longer decides. This is the assertion the test exists for. It
//     also covers an application stopped and started again: first ran on the
//     core before it was stopped, and its start after that was refused, so it
//     holds nothing.
//  6. The three apps are deleted.
//
// After each reboot, an application counts as running only with a boot time
// after the device's, and as refused only with a refusal from after the
// device's boot: what the controller last heard before the reboot proves
// nothing about the boot after it.
//
// Test params
// -----------
//   - HYPERVISOR. Skipped under Kubevirt, where the kubelet selects CPUs rather
//     than the pillar allocator this test exercises.
//
// Suite placement
// ---------------
//   - TestAppsSuite, right after TestCPUIsolatedPool: it needs the same device
//     (same name, same kernel command line), so the VM is reused.
func TestCPUPlacementRebootPrecedence(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	if hypervisor == evetest.HypervisorKubevirt {
		evetestT.Skip("under Kubevirt the kubelet selects CPUs, not the pillar allocator")
	}

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              isolatedDevName,
			MinCPUs:           8,
			ThreadsPerCore:    2,
			WithHypervisor:    hypervisor,
			WithGrubOptions:   isolationGrubOptions(),
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(isolatedDevName)
	evetest.Checkpoint("setup-done")

	isolated, err := device.IsolatedCPUs()
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(isolated).To(Equal(evetest.ParseCPUList(isolatedCPUList)),
		"the kernel isolates %v, not the requested %s", isolated, isolatedCPUList)
	topo, err := device.HostCPUTopology()
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(wholeIsolatedCores(topo, isolated)).To(HaveLen(2),
		"isolcpus=%s must cover exactly two whole physical cores, one for the "+
			"filler and one for the contenders (topology: %+v)",
		isolatedCPUList, topo.CPUs)

	devConfig := evetest.NewEdgeDeviceConfig(isolatedDevName)

	addMgmtPort(devConfig)
	niUUID := addLocalNI(devConfig)

	apps := make([]*placedApp, 0, 3)
	for i, appName := range []string{"cpu-precedence-a", "cpu-precedence-b", "cpu-precedence-c"} {
		spec := isolatedWholeCoreApp(appName, 2, appSSHFwdPort+uint16(i))
		config := placementAppConfig(spec, niUUID, 0)
		config.Activate = false
		apps = append(apps, &placedApp{spec: spec, uuid: devConfig.AddApplication(config)})
	}
	slices.SortFunc(apps, func(a, b *placedApp) int {
		return strings.Compare(a.uuid.String(), b.uuid.String())
	})
	filler, first, second := apps[0], apps[1], apps[2]
	evetest.Logger().Infof("UUID order: filler %q (%s), first %q (%s), second %q (%s)",
		filler.spec.appName, filler.uuid, first.spec.appName, first.uuid,
		second.spec.appName, second.uuid)

	// Phase 1: the filler takes one of the two isolated cores.
	devConfig.UpdateApplication(filler.uuid, placementAppConfig(filler.spec, niUUID, 0))
	device.ApplyConfig(devConfig, true, true)
	device.WaitUntilAppIsRunning(filler.uuid, placementRunningTimeout)
	assertAppPlacement(t, device, topo, filler, true)
	t.Expect(subtractCPUs(filler.dedicated, isolated)).To(BeEmpty(),
		"the filler %q asked for an isolated core but holds %v, outside the "+
			"isolated set %v", filler.spec.appName, filler.dedicated, isolated)
	contest := cpuContest{
		device:     device,
		topo:       topo,
		filler:     filler,
		fillerCPUs: slices.Clone(filler.dedicated),
		contested:  subtractCPUs(isolated, filler.dedicated),
	}
	t.Expect(wholeIsolatedCores(topo, contest.contested)).To(HaveLen(1),
		"with the filler %q on %v, the isolated CPUs left (%v) must be exactly "+
			"one whole core for the two contenders", filler.spec.appName,
		filler.dedicated, contest.contested)
	evetest.Checkpoint("filler-running")

	// Phase 2: both contenders activated together; the plan breaks the tie.
	for _, app := range []*placedApp{first, second} {
		devConfig.UpdateApplication(app.uuid, placementAppConfig(app.spec, niUUID, 0))
	}
	device.ApplyConfig(devConfig, true, true)
	contest.assert(t, first, second, time.Time{}, true,
		"neither held the core before, so the tie is broken by UUID order")
	evetest.Checkpoint("contest-decided")

	// Phase 3: a reboot through the controller, which stops the apps for it,
	// with the same history.
	boot := requestRebootAndAwaitPlacement(t, device, []*placedApp{filler})
	contest.assert(t, first, second, boot, true,
		"it ran on the core until the reboot and the other was refused it, which "+
			"is also the UUID order")
	evetest.Checkpoint("keep-verified")

	// Phase 4: second takes the core while first is stopped, and keeps it.
	setPlacementAppsActivated(t, device, devConfig, niUUID, []*placedApp{first, second}, false)
	evetest.Checkpoint("contenders-stopped")
	devConfig.UpdateApplication(second.uuid, placementAppConfig(second.spec, niUUID, 0))
	device.ApplyConfig(devConfig, true, true)
	alone := awaitPlacementDecision(t, device, second, time.Time{})
	t.Expect(runsSince(alone, time.Time{})).To(BeTrue(),
		"%q was started alone with a whole isolated core free and must run on it: %s",
		second.spec.appName, describePlacementOutcome(second, alone))
	assertAppPlacement(t, device, topo, second, true)
	t.Expect(second.dedicated).To(ConsistOf(contest.contested),
		"%q was started alone and must run on the free isolated core %v, but "+
			"holds %v", second.spec.appName, contest.contested, second.dedicated)
	secondBoot := alone.GetBootTime().AsTime()
	evetest.Checkpoint("second-running-alone")

	devConfig.UpdateApplication(first.uuid, placementAppConfig(first.spec, niUUID, 0))
	device.ApplyConfig(devConfig, true, true)
	contest.assert(t, second, first, time.Time{}, false,
		"it runs on the core and nothing stopped it; a running workload is never "+
			"moved for one that starts after it")
	t.Expect(device.GetAppInfo(second.uuid).GetBootTime().AsTime()).To(
		BeTemporally("==", secondBoot),
		"%q was restarted when %q was started, which is refused the core it holds",
		second.spec.appName, first.spec.appName)
	evetest.Checkpoint("swap-verified")

	// Phase 5: a reboot through the controller gives the core back to the app
	// that held it until the reboot.
	boot = requestRebootAndAwaitPlacement(t, device, []*placedApp{filler})
	contest.assert(t, second, first, boot, true,
		fmt.Sprintf("it ran on the core until the reboot, and %q was refused it; "+
			"a tie broken by UUID order gives the core to the app that was "+
			"refused before the reboot and takes it from the one running on it",
			first.spec.appName))
	evetest.Checkpoint("precedence-verified")

	for _, app := range apps {
		deleteAppAndWait(t, device, devConfig, app.uuid)
	}
}
