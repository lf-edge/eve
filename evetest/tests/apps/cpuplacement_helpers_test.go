// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// The CPU placement of app instances as the device decides it: which app gets
// contended CPUs and which is refused them, and what a reboot, a restart or a
// change waiting for one must leave as it is.
//
// The CPU placement tests written before this file keep their helpers where
// they are (cpuplacement_test.go and the other cpu*_test.go files); this file
// builds on them.

package apps_test

import (
	"fmt"
	"slices"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	uuid "github.com/satori/go.uuid"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
)

// assertDomainUntouched checks that the application still runs as the domain
// that booted at bootTime, placed as before: assertAppPlacement for the policy
// it runs with, the same host CPUs, the vCPUs on the same host CPUs as before.
// after names what the domain had to stay untouched through.
func assertDomainUntouched(t *GomegaWithT, device *evetest.EdgeDevice,
	topo evetest.HostTopology, app *placedApp, before domainCPUStatus,
	bootTime time.Time, after string) {
	appName := app.spec.appName
	info := device.GetAppInfo(app.uuid)
	t.Expect(info.GetState()).To(Equal(eveinfo.ZSwState_RUNNING),
		"%q is not running after %s", appName, after)
	t.Expect(info.GetBootTime().AsTime()).To(BeTemporally("==", bootTime),
		"%q booted again after %s, which waits for a restart the user asks for",
		appName, after)
	assertAppPlacement(t, device, topo, app, true)
	t.Expect(app.status.CPUs).To(ConsistOf(before.CPUs),
		"%q runs on host CPUs %v after %s, not on the %v it started with",
		appName, app.status.CPUs, after, before.CPUs)
	t.Expect(slices.Equal(app.status.Placement.Assigned.CPUs,
		before.Placement.Assigned.CPUs)).To(BeTrue(),
		"the vCPUs of %q run on host CPUs %v after %s, not on the %v they "+
			"started on", appName, app.status.Placement.Assigned.CPUs, after,
		before.Placement.Assigned.CPUs)
}

// cpuContest is a whole core two applications contend for, while a third, the
// filler, holds another core of the same pool.
type cpuContest struct {
	device *evetest.EdgeDevice
	topo   evetest.HostTopology
	filler *placedApp
	// fillerCPUs is what the filler held when it started alone; it must
	// never lose them.
	fillerCPUs []uint32
	// contested is the whole core the filler left free.
	contested []uint32
}

// assert waits until the device has decided both contenders and checks that
// winner runs on the contested core and loser is refused, with nothing else
// moved: the filler keeps its core and the set-wide placement invariants hold.
// since is the device's boot time after a reboot, the zero time otherwise
// (see awaitPlacementDecision). requireOptimal is passed to assertAppPlacement
// for winner: true when winner must also sit on the slot the plan set aside
// for it (reported PLACED), false when it started while the plan gave the
// core to another app, so that its placement is valid but not the plan's. why
// says why winner is the one to run on the core, for the failure messages.
func (c cpuContest) assert(t *GomegaWithT, winner, loser *placedApp,
	since time.Time, requireOptimal bool, why string) {
	winnerInfo := awaitPlacementDecision(t, c.device, winner, since)
	loserInfo := awaitPlacementDecision(t, c.device, loser, since)
	outcome := describePlacementOutcome(winner, winnerInfo) + "; " +
		describePlacementOutcome(loser, loserInfo)
	logPlacementDiagnostics(c.device, []uuid.UUID{c.filler.uuid, winner.uuid, loser.uuid},
		placementShellTimeout)

	t.Expect(runsSince(winnerInfo, since)).To(BeTrue(),
		"%q must run on the contested core %v: %s. Instead: %s",
		winner.spec.appName, c.contested, why, outcome)
	t.Expect(refusedSince(loserInfo, since)).To(BeTrue(),
		"%q must be refused the contested core %v, which %q gets: %s. Instead: %s",
		loser.spec.appName, c.contested, winner.spec.appName, why, outcome)
	t.Expect(loserInfo.GetCpuPlacementError()).To(Equal(errInsufficient),
		"%q is refused a core that %q holds or is planned onto, and no repack "+
			"can make room for both: %s", loser.spec.appName, winner.spec.appName,
		outcome)
	t.Expect(loserInfo.GetState()).ToNot(BeElementOf(eveinfo.ZSwState_RUNNING,
		eveinfo.ZSwState_BOOTING),
		"%q was refused its CPUs but is reported %s; a refused workload never "+
			"starts", loser.spec.appName, loserInfo.GetState())
	t.Expect(loserInfo.GetAssignedCpus().GetCpuIds()).To(BeEmpty(),
		"%q was refused its CPUs but is reported holding %v", loser.spec.appName,
		loserInfo.GetAssignedCpus().GetCpuIds())

	assertAppPlacement(t, c.device, c.topo, c.filler, true)
	t.Expect(c.filler.dedicated).To(ConsistOf(c.fillerCPUs),
		"the filler %q moved from %v to %v; it ran through the contest and "+
			"sorts before both contenders, so nothing may take its core",
		c.filler.spec.appName, c.fillerCPUs, c.filler.dedicated)
	assertAppPlacement(t, c.device, c.topo, winner, requireOptimal)
	t.Expect(winner.dedicated).To(ConsistOf(c.contested),
		"%q runs, but on %v rather than on the contested core %v",
		winner.spec.appName, winner.dedicated, c.contested)
	assertPlacementSetInvariants(t, c.device, c.topo, []*placedApp{c.filler, winner})
}

// requestRebootAndAwaitPlacement reboots the device through the controller,
// waits until the given applications run placed again, and returns the
// device's new boot time. Through the controller, zedagent stops the apps for
// the reboot (a stop for a device operation, not by the user), which is what
// a device reboot looks like in the field; a reboot from the shell skips it.
func requestRebootAndAwaitPlacement(t *GomegaWithT, device *evetest.EdgeDevice,
	placed []*placedApp) time.Time {
	before := device.BootTime()
	evetest.Logger().Infof("Rebooting the device through the controller")
	device.RequestReboot(true, true)
	t.Eventually(device.BootTime, placementSettleTimeout, placementPolling).Should(
		BeTemporally(">", before), "the device reports no boot after the reboot")
	waitUntilPlacementRestored(t, device, placed)
	return device.BootTime()
}

// awaitPlacementDecision waits until the device has either run the application
// or refused its CPU placement since the given time (see runsSince and
// refusedSince), and returns the info that says so. After a reboot, since is
// the device's boot time: what the controller last heard before the reboot
// proves nothing about the boot after it.
func awaitPlacementDecision(t *GomegaWithT, device *evetest.EdgeDevice, app *placedApp,
	since time.Time) *eveinfo.ZInfoApp {
	var info *eveinfo.ZInfoApp
	t.Eventually(func() bool {
		info = device.GetAppInfo(app.uuid)
		return runsSince(info, since) || refusedSince(info, since)
	}, placementRunningTimeout, placementPolling).Should(BeTrue(), func() string {
		return "the device neither ran nor refused " + describePlacementOutcome(app, info)
	})
	return info
}

// runsSince reports whether the app runs, booted after since, with no CPU
// placement failure.
func runsSince(info *eveinfo.ZInfoApp, since time.Time) bool {
	return info.GetState() == eveinfo.ZSwState_RUNNING &&
		info.GetBootTime() != nil && info.GetBootTime().AsTime().After(since) &&
		info.GetCpuPlacementStatus() != eveinfo.CPUPlacementStatus_CPU_PLACEMENT_STATUS_FAILED
}

// refusedSince reports whether the app's CPU placement failed, with an ERROR
// saying why from after since.
func refusedSince(info *eveinfo.ZInfoApp, since time.Time) bool {
	refusal := refusalError(info.GetAppErr())
	return info.GetCpuPlacementStatus() == eveinfo.CPUPlacementStatus_CPU_PLACEMENT_STATUS_FAILED &&
		refusal != nil && refusal.GetTimestamp().AsTime().After(since)
}

// describePlacementOutcome sums up what the device last said about an
// application's placement, for failure messages.
func describePlacementOutcome(app *placedApp, info *eveinfo.ZInfoApp) string {
	var errs []string
	for _, appErr := range info.GetAppErr() {
		errs = append(errs, fmt.Sprintf("%s at %v: %s", appErr.GetSeverity(),
			appErr.GetTimestamp().AsTime(), appErr.GetDescription()))
	}
	return fmt.Sprintf("%q (UUID %s) is %s, booted %v, CPU placement %s/%s, "+
		"assigned CPUs %v, errors %q", app.spec.appName, app.uuid, info.GetState(),
		info.GetBootTime().AsTime(), info.GetCpuPlacementStatus(),
		info.GetCpuPlacementError(), info.GetAssignedCpus().GetCpuIds(), errs)
}
