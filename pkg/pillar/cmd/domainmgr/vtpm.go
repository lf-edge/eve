// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"errors"
	"fmt"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/types"
	procutils "github.com/lf-edge/eve/pkg/pillar/utils/proc"
)

const (
	vtpmStartupAttempts = 3
	vtpmRetryDelay      = 3 * time.Second
)

// setupVirtualTPM retries the same instance without deleting its persistent state.
func setupVirtualTPM(task types.Task, domainName string, wp *types.WatchdogParam,
	retryDelay time.Duration) error {
	var wk *procutils.WatchdogKicker
	if wp != nil {
		wk = procutils.NewWatchdogKicker(wp.Ps, wp.AgentName, wp.WarnTime, wp.ErrTime)
	}
	var err error
	for attempt := 1; attempt <= vtpmStartupAttempts; attempt++ {
		err = task.VirtualTPMSetup(domainName, wp)
		if err == nil || errors.Is(err, hypervisor.ErrVirtualTPMUnsupported) {
			return err
		}
		if attempt == vtpmStartupAttempts {
			break
		}
		log.Warnf("vTPM setup for %s failed (attempt %d/%d), retrying: %v",
			domainName, attempt, vtpmStartupAttempts, err)
		deadline := time.Now().Add(retryDelay)
		for time.Now().Before(deadline) {
			wk.Kick()
			time.Sleep(min(100*time.Millisecond, time.Until(deadline)))
		}
	}
	startupErr := fmt.Errorf("vTPM startup failed for %s after %d attempts: %w",
		domainName, vtpmStartupAttempts, err)
	// The last request may have completed after its client-side timeout.
	// Terminate without purging the VM's persistent TPM state.
	if cleanupErr := task.VirtualTPMTerminate(domainName, wp); cleanupErr != nil {
		return errors.Join(startupErr, fmt.Errorf("vTPM cleanup failed: %w", cleanupErr))
	}
	return startupErr
}
