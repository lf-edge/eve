// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Test that a CPU placement change to a running application waits for its
// restart, and says so.

package apps_test

import (
	"fmt"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
)

const (
	// unrelatedStartDelay is the start delay phase 3 gives the application. It
	// only moves the moment the device would release the app after a reboot,
	// which is long past, so it never delays the restart of phase 4.
	unrelatedStartDelay = time.Second

	// restartWarningHoldWindow is how long phases 3 and 5 keep checking the
	// application's info messages once the change they make is handled, for
	// the messages that change causes to reach the controller.
	restartWarningHoldWindow = time.Minute
)

// TestCPUPlacementChangeWaitsForRestart verifies that changing the CPU placement
// of a running application is a change that waits for the application's
// restart, reported to the controller as such, and not an error.
//
// The CPU placement is a fixed resource: the domain is created with its CPUs,
// so a new placement only takes effect when the application is started again.
// The device must not restart the application by itself to apply it, and it
// must not call the application broken either: it keeps running exactly as it
// started, and its info carries a WARNING that names the change and says that a
// restart applies it. A controller that shows an ERROR for this, as the device
// used to report it, marks a healthy application as failed and leaves the user
// guessing what to do about it.
//
// The warning describes the difference between what the application runs with
// and what it is configured with, so it follows that difference and nothing
// else: it survives config updates that change something else, it goes once a
// restart applies the change, and it goes by itself when the change is undone
// before a restart.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- placement is not network dependent; one
//     mgmt+apps port is enough to run the app and reach it over SSH.
//
// Device configuration
// --------------------
//   - SystemAdapter for eth0 (DHCP, mgmt+apps), local NI "local-ni".
//   - The warm 8-CPU, 2-threads-per-core device the other CPU placement tests
//     share: EVE reserves the lowest core, which leaves the dedicated pool three
//     whole cores, and the app needs one.
//   - One VM app with 2 vCPUs, deployed with policy HOUSEKEEPING (shared,
//     unpinned) and moved between that and DEDICATED (pinned, whole core, both
//     SMT threads as vCPUs, the shape TestCPUPlacementWholeCoreSMT deploys). The
//     two configs differ in the CPU placement fields alone.
//
// Phases / assertions
// -------------------
//  1. shared-running: the app runs on the shared pool, verified with
//     assertAppPlacement; its boot time and CPUs are recorded.
//  2. restart-pending: the placement is changed to DEDICATED without a restart.
//     The app keeps running with the same boot time, on the same CPUs, still
//     with no placement status (it runs unpinned), and its info carries exactly
//     one error: a WARNING whose description starts with restartWarningPrefix
//     and names "CPUPlacement.Policy housekeeping -> dedicated", with
//     restartWarningRetry as its retry condition. The app's state is RUNNING,
//     not ERROR.
//  3. warning-kept: an unrelated change that applies at once -- the app's start
//     delay -- is handled by zedmanager (its start time moves by the delay).
//     Every info message sent from the change on carries the same warning,
//     the latest one also with the same time, and the domain is untouched.
//  4. restart-applied: the app is restarted by its restart counter. It boots
//     again, now on a dedicated whole core per assertAppPlacement (placed as
//     planned), and reports no error at all.
//  5. revert-pending, revert-undone: the placement is changed back to
//     HOUSEKEEPING without a restart, and the warning names "CPUPlacement.Policy
//     dedicated -> housekeeping"; then the change is undone (DEDICATED again),
//     and the warning goes by itself and stays gone: every info message for
//     the same window as phase 3 reports no error. The domain is untouched
//     throughout: same boot time, the vCPUs on the same host CPUs.
//  6. The app is deleted.
//
// Test params
// -----------
//   - HYPERVISOR. Skipped under Kubevirt, where the kubelet selects CPUs rather
//     than the pillar allocator this test exercises.
//
// Suite placement
// ---------------
//   - TestAppsSuite, after TestCPUPlacementFailsClosed: it wants the same device
//     (8 CPUs, 2 threads per core), so the VM is reused.
func TestCPUPlacementChangeWaitsForRestart(test *testing.T) {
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
			Name:              devName,
			MinCPUs:           8,
			ThreadsPerCore:    2,
			WithHypervisor:    hypervisor,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	topo, err := device.HostCPUTopology()
	t.Expect(err).ToNot(HaveOccurred())
	expectSMT(t, topo, "the dedicated placement the app is moved to takes a "+
		"whole core with both of its threads as vCPUs")

	devConfig := evetest.NewEdgeDeviceConfig(devName)

	addMgmtPort(devConfig)
	niUUID := addLocalNI(devConfig)

	sharedSpec := sharedApp("cpu-restart-app", 2, appSSHFwdPort)
	dedicatedSpec := wholeCoreSMTApp(sharedSpec.appName, sharedSpec.vCPUs, sharedSpec.sshFwdPort)
	appName := sharedSpec.appName

	// Phase 1: the app runs as it was deployed, on the shared pool.
	app := &placedApp{
		spec: sharedSpec,
		uuid: devConfig.AddApplication(placementAppConfig(sharedSpec, niUUID, 0)),
	}
	device.ApplyConfig(devConfig, true, true)
	device.WaitUntilAppIsRunning(app.uuid, placementRunningTimeout)
	assertAppPlacement(t, device, topo, app, true)
	sharedStatus := app.status
	started := device.GetAppInfo(app.uuid).GetBootTime()
	t.Expect(started).ToNot(BeNil(),
		"%q is reported as running but without a boot time", appName)
	bootTime := started.AsTime()
	evetest.Checkpoint("shared-running")

	// Phase 2: the change to DEDICATED waits for the restart.
	updates, stop := device.WatchAppInfo(app.uuid)
	devConfig.SetApplicationCPUPlacement(app.uuid, dedicatedSpec.placement)
	device.ApplyConfig(devConfig, true, true)
	warning := awaitRestartWarning(t, updates, appName, bootTime,
		"CPUPlacement.Policy housekeeping -> dedicated",
		placementSettleTimeout, placementPolling)
	stop()
	assertDomainUntouched(t, device, topo, app, sharedStatus, bootTime,
		"the change of its CPU placement to dedicated")
	evetest.Checkpoint("restart-pending")

	// Phase 3: a change that applies at once leaves the warning as it is.
	startBefore, found := appStartTime(device, app.uuid)
	t.Expect(found).To(BeTrue(), "zedmanager publishes no status for %q", appName)
	updates, stop = device.WatchAppInfo(app.uuid)
	devConfig.UpdateApplication(app.uuid, placementAppConfig(dedicatedSpec, niUUID,
		uint32(unrelatedStartDelay/time.Second)))
	device.ApplyConfig(devConfig, true, true)
	t.Eventually(func(g Gomega) {
		start, found := appStartTime(device, app.uuid)
		g.Expect(found).To(BeTrue(), "zedmanager publishes no status for %q", appName)
		g.Expect(start).To(BeTemporally("==", startBefore.Add(unrelatedStartDelay)))
	}, placementSettleTimeout, placementPolling).Should(Succeed(),
		"zedmanager did not apply the start delay of %q: its start time did not "+
			"move from %v by %v, so the rest of this phase would check a warning "+
			"from before the update", appName, startBefore, unrelatedStartDelay)
	expectEveryAppInfo(t, updates, restartWarningHoldWindow, placementPolling,
		func(g Gomega, info *eveinfo.ZInfoApp) {
			expectUndisturbed(g, info, appName, bootTime)
			got := restartWarning(info.GetAppErr())
			g.Expect(got).ToNot(BeNil(),
				"%q stopped reporting that its CPU placement change waits for a "+
					"restart after an update of its start delay, reporting %v",
				appName, info.GetAppErr())
			g.Expect(got.GetDescription()).To(Equal(warning.GetDescription()),
				"the restart-required warning of %q changed with an update of its "+
					"start delay, which it does not describe", appName)
		})
	stop()
	latest := restartWarning(device.GetAppInfo(app.uuid).GetAppErr())
	t.Expect(latest).ToNot(BeNil(),
		"%q no longer reports that its CPU placement change waits for a restart, "+
			"although only its start delay changed", appName)
	t.Expect(latest.GetDescription()).To(Equal(warning.GetDescription()),
		"the restart-required warning of %q changed with an update of its start "+
			"delay, which it does not describe", appName)
	t.Expect(latest.GetTimestamp().AsTime()).To(
		BeTemporally("==", warning.GetTimestamp().AsTime()),
		"the restart-required warning of %q got a new time with an update of its "+
			"start delay; the change it describes waits since %v",
		appName, warning.GetTimestamp().AsTime())
	assertDomainUntouched(t, device, topo, app, sharedStatus, bootTime,
		"an update of its start delay")
	evetest.Checkpoint("warning-kept")

	// Phase 4: the restart applies the change.
	restartPlacementApps(t, device, []*placedApp{app})
	restartedBoot := device.GetAppInfo(app.uuid).GetBootTime().AsTime()
	app.spec = dedicatedSpec
	assertAppPlacement(t, device, topo, app, true)
	dedicatedStatus := app.status
	t.Eventually(func() []*eveinfo.ErrorInfo {
		return device.GetAppInfo(app.uuid).GetAppErr()
	}, placementSettleTimeout, placementPolling).Should(BeEmpty(),
		"%q was restarted with its new CPU placement, so nothing waits for a "+
			"restart any more and it has nothing to report", appName)
	evetest.Checkpoint("restart-applied")

	// Phase 5: a change back to HOUSEKEEPING waits for a restart as well, and
	// undoing it before the restart leaves nothing to wait for.
	updates, stop = device.WatchAppInfo(app.uuid)
	devConfig.SetApplicationCPUPlacement(app.uuid, sharedSpec.placement)
	device.ApplyConfig(devConfig, true, true)
	awaitRestartWarning(t, updates, appName, restartedBoot,
		"CPUPlacement.Policy dedicated -> housekeeping",
		placementSettleTimeout, placementPolling)
	stop()
	assertDomainUntouched(t, device, topo, app, dedicatedStatus, restartedBoot,
		"the change of its CPU placement back to housekeeping")
	evetest.Checkpoint("revert-pending")

	updates, stop = device.WatchAppInfo(app.uuid)
	devConfig.SetApplicationCPUPlacement(app.uuid, dedicatedSpec.placement)
	device.ApplyConfig(devConfig, true, true)
	var lastSeen []*eveinfo.ErrorInfo
	t.Eventually(updates, placementSettleTimeout, placementPolling).Should(Receive(
		matchers.SatisfyPredicate("the restart-required warning of "+appName+" is gone",
			func(info *eveinfo.ZInfoApp) bool {
				lastSeen = info.GetAppErr()
				return len(lastSeen) == 0
			}).StopIf(domainDisturbed(restartedBoot))),
		func() string {
			return fmt.Sprintf("the CPU placement of %q was set back to what it "+
				"runs with, so nothing waits for a restart, but it still reports %v",
				appName, lastSeen)
		})
	expectEveryAppInfo(t, updates, restartWarningHoldWindow, placementPolling,
		func(g Gomega, info *eveinfo.ZInfoApp) {
			expectUndisturbed(g, info, appName, restartedBoot)
			g.Expect(info.GetAppErr()).To(BeEmpty(),
				"%q reports %v again after its CPU placement change was undone; "+
					"nothing waits for a restart", appName, info.GetAppErr())
		})
	stop()
	assertDomainUntouched(t, device, topo, app, dedicatedStatus, restartedBoot,
		"undoing a change of its CPU placement")
	evetest.Checkpoint("revert-undone")

	deleteAppAndWait(t, device, devConfig, app.uuid)
}
