// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// TestAppVTPMStartupRetryRecovery pauses vtpmd until a launch attempt times
// out, then resumes it. The same activation must recover through its retries
// with the original guest TPM state and exactly one SWTPM instance.
func TestAppVTPMStartupRetryRecovery(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	device, config, niUUID := setupVTPMDevice(evetestT, true)
	id := addVTPMTestApp(config, niUUID, "vtpm-startup-retry", 2222)
	device.ApplyConfig(config, true, true)
	device.WaitUntilAppIsRunning(id, appRunningTimeout)
	marker := newVTPMMarker(evetestT)
	writeGuestTPMMarker(t, device, id, marker)
	device.DeactivateApplication(id, true, appRunningTimeout)
	expectSwtpmProcessCount(t, device, id, 0)
	expectVTPMQEMUStopped(t, device, id)

	retryPattern := "vTPM setup for " + id.String()
	failurePattern := "vTPM startup failed for " + id.String()
	retriesBefore := newlogCount(t, device, retryPattern)
	failuresBefore := newlogCount(t, device, failurePattern)
	out, stderr, err := device.RunShellScript("pgrep -x vtpm", appSSHTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(), "locate vtpmd: %s", stderr)
	pids := strings.Fields(out)
	t.Expect(pids).To(HaveLen(1), "expected one vtpmd process, got %q", out)
	pid, err := strconv.Atoi(pids[0])
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(pid).To(BeNumerically(">", 1))
	resume := fmt.Sprintf("test \"$(cat /proc/%d/comm)\" = vtpm && kill -CONT %d", pid, pid)
	paused := true
	defer func() {
		if paused {
			_, stderr, err := device.RunShellScript(resume, appSSHTimeout, 0)
			if err != nil {
				evetestT.Errorf("resume vtpmd after test failure: %v: %s", err, stderr)
			}
		}
	}()
	_, stderr, err = device.RunShellScript(fmt.Sprintf("kill -STOP %d", pid), appSSHTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(), "pause vtpmd: %s", stderr)
	evetest.Checkpoint("vtpm-service-paused")

	device.ActivateApplication(id, false, 0)
	t.Eventually(func(g Gomega) {
		expectVTPMQEMUStopped(g, device, id)
		g.Expect(newlogCount(t, device, retryPattern)).To(BeNumerically(">", retriesBefore),
			"no vTPM startup retry was observed")
	}, 2*time.Minute, time.Second).Should(Succeed())
	var status pillartypes.DomainStatus
	t.Expect(evetest.ReadPublication(device, "domainmgr", false, id.String(), &status)).To(Succeed())
	t.Expect(status.Activated).To(BeFalse())
	t.Expect(status.BootFailed).To(BeFalse(), "vTPM retries exhausted before the service was resumed")
	evetest.Checkpoint("vtpm-first-attempt-timed-out")

	_, stderr, err = device.RunShellScript(resume, appSSHTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(), "resume vtpmd: %s", stderr)
	paused = false
	device.WaitUntilAppIsRunning(id, appRunningTimeout)
	t.Expect(evetest.ReadPublication(device, "domainmgr", false, id.String(), &status)).To(Succeed())
	t.Expect(status.Activated).To(BeTrue())
	t.Expect(status.VirtualTPM).To(BeTrue())
	t.Expect(status.HasError()).To(BeFalse(), "unexpected activation error: %s", status.Error)
	t.Expect(newlogCount(t, device, failurePattern)).To(Equal(failuresBefore),
		"activation exhausted its startup retries instead of recovering")
	expectGuestTPMMarker(t, device, id, marker)
	expectOneSwtpmProcess(t, device, id)
	evetest.Checkpoint("vtpm-startup-retry-recovered")
}

func expectVTPMStartupFailure(t *WithT, device *evetest.EdgeDevice, id uuid.UUID) {
	t.Eventually(func(g Gomega) {
		var status pillartypes.DomainStatus
		g.Expect(evetest.ReadPublication(device, "domainmgr", false, id.String(), &status)).To(Succeed())
		g.Expect(status.Error).To(ContainSubstring("vTPM startup failed"))
		g.Expect(status.Error).To(ContainSubstring("after 3 attempts"))
		g.Expect(status.BootFailed).To(BeTrue())
		g.Expect(status.Activated).To(BeFalse())
		g.Expect(status.VirtualTPM).To(BeFalse())
	}, 4*time.Minute, pollingInterval).Should(Succeed())

	// Require the controller-facing error as well as the local domain status.
	t.Eventually(func(g Gomega) {
		info := device.GetAppInfo(id)
		g.Expect(info).ToNot(BeNil())
		g.Expect(info.GetState()).ToNot(Equal(eveinfo.ZSwState_RUNNING))
		var descriptions []string
		for _, appErr := range info.GetAppErr() {
			descriptions = append(descriptions, appErr.GetDescription())
		}
		g.Expect(strings.Join(descriptions, "\n")).To(ContainSubstring("vTPM startup failed"))
	}, 3*time.Minute, pollingInterval).Should(Succeed())
	expectVTPMQEMUStopped(t, device, id)
}

func expectVTPMQEMUStopped(g Gomega, device *evetest.EdgeDevice, id uuid.UUID) {
	// Match QEMU itself, not the shell executing this check. A pgrep error
	// must fail the assertion rather than count as an absent process.
	script := fmt.Sprintf(`uuid=%s
pgrep -f "[q]emu-system.*-uuid $uuid([[:space:]]|$)"
rc=$?
test "$rc" -eq 1`, id)
	out, stderr, err := device.RunShellScript(script, appSSHTimeout, 0)
	g.Expect(err).ToNot(HaveOccurred(), "QEMU must remain stopped for %s: %s %s", id, out, stderr)
}
