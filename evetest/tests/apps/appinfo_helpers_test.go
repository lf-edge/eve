// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// What the controller hears about the app instance: its ZInfoApp messages,
// with the app's state, boot time and errors, and the warnings among them.

package apps_test

import (
	"fmt"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
)

// restartWarningPrefix and restartWarningRetry are the description and the
// retry condition of the warning an application carries while a change to its
// settings waits for a restart. The description names the changed settings
// after the prefix.
const (
	restartWarningPrefix = "Restart required to apply the changed settings: "
	restartWarningRetry  = "The changed settings are applied when the application is restarted"
)

// restartWarning returns the WARNING that says a change waits for the
// application's restart, or nil.
func restartWarning(errs []*eveinfo.ErrorInfo) *eveinfo.ErrorInfo {
	for _, appErr := range errs {
		if appErr.GetSeverity() == eveinfo.Severity_SEVERITY_WARNING &&
			strings.HasPrefix(appErr.GetDescription(), restartWarningPrefix) {
			return appErr
		}
	}
	return nil
}

// domainDisturbed stops a wait as soon as the application is no longer the
// domain that booted at bootTime: a change that waits for a restart must not
// stop or restart it.
func domainDisturbed(bootTime time.Time) func(*eveinfo.ZInfoApp) (string, bool) {
	return func(info *eveinfo.ZInfoApp) (string, bool) {
		if info.GetState() != eveinfo.ZSwState_RUNNING {
			return "the application is no longer running: the device stopped it " +
				"for a change that waits for a restart", true
		}
		if bt := info.GetBootTime(); bt == nil || !bt.AsTime().Equal(bootTime) {
			return "the application booted again: the device restarted it by " +
				"itself for a change that waits for a restart", true
		}
		return "", false
	}
}

// expectUndisturbed fails g unless the application is still the running domain
// that booted at bootTime (see domainDisturbed).
func expectUndisturbed(g Gomega, info *eveinfo.ZInfoApp, appName string,
	bootTime time.Time) {
	reason, disturbed := domainDisturbed(bootTime)(info)
	g.Expect(disturbed).To(BeFalse(), "%q: %s", appName, reason)
}

// awaitRestartWarning waits up to timeout for the info message that reports a
// change to the running application as waiting for its restart, and checks
// that the message says exactly that: one error, a WARNING naming the change,
// with the restart as its retry condition, on an application still RUNNING in
// the boot it had. It returns the warning.
func awaitRestartWarning(t *GomegaWithT, updates <-chan *eveinfo.ZInfoApp,
	appName string, bootTime time.Time, change string,
	timeout, polling time.Duration) *eveinfo.ErrorInfo {
	var reported *eveinfo.ZInfoApp
	var lastSeen []*eveinfo.ErrorInfo
	t.Eventually(updates, timeout, polling).Should(Receive(
		matchers.SatisfyPredicate("the device reports that "+appName+" waits for a restart",
			func(info *eveinfo.ZInfoApp) bool {
				lastSeen = info.GetAppErr()
				if restartWarning(lastSeen) == nil {
					return false
				}
				reported = info
				return true
			}).StopIf(domainDisturbed(bootTime))),
		func() string {
			return fmt.Sprintf("%q runs with settings that are no longer its "+
				"configured ones, but the device never reported a WARNING that the "+
				"change %q waits for a restart; the errors it reported were %v",
				appName, change, lastSeen)
		})

	errs := reported.GetAppErr()
	t.Expect(errs).To(HaveLen(1),
		"a change waiting for the restart of %q must be its only error, but it "+
			"reports %v", appName, errs)
	warning := errs[0]
	t.Expect(warning.GetSeverity()).To(Equal(eveinfo.Severity_SEVERITY_WARNING),
		"%q is running as it was started, so a change waiting for its restart is "+
			"a warning; reported at %s it would make a controller show a healthy "+
			"application as failed", appName, warning.GetSeverity())
	t.Expect(warning.GetDescription()).To(ContainSubstring(change),
		"the restart-required warning of %q does not name the change %q",
		appName, change)
	t.Expect(warning.GetRetryCondition()).To(Equal(restartWarningRetry),
		"the restart-required warning of %q must tell the user that a restart "+
			"applies the change", appName)
	t.Expect(reported.GetState()).To(Equal(eveinfo.ZSwState_RUNNING),
		"%q must keep running while a change waits for its restart", appName)
	evetest.Logger().Infof("%q waits for a restart: %q (retry: %q)",
		appName, warning.GetDescription(), warning.GetRetryCondition())
	return warning
}

// expectEveryAppInfo checks every info message that arrives on updates during
// window with check. The channel is drained on every poll, so no message goes
// unchecked however many arrive.
func expectEveryAppInfo(t *GomegaWithT, updates <-chan *eveinfo.ZInfoApp,
	window, polling time.Duration, check func(g Gomega, info *eveinfo.ZInfoApp)) {
	t.Consistently(func(g Gomega) {
		for {
			select {
			case info, open := <-updates:
				if !open {
					return
				}
				check(g, info)
			default:
				return
			}
		}
	}, window, polling).Should(Succeed())
}
