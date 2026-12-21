// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

type vtpmTestTask struct {
	types.Task
	failures       int
	err            error
	attempts       int
	setupCalls     int
	createCalls    int
	terminateCalls int
	terminateErr   error
}

func (task *vtpmTestTask) VirtualTPMSetup(_ string, _ *types.WatchdogParam) error {
	task.attempts++
	if task.attempts <= task.failures {
		return task.err
	}
	return nil
}

func (task *vtpmTestTask) VirtualTPMTerminate(_ string, _ *types.WatchdogParam) error {
	task.terminateCalls++
	return task.terminateErr
}

func (task *vtpmTestTask) Setup(types.DomainStatus, types.DomainConfig,
	*types.AssignableAdapters, *types.ConfigItemValueMap, *os.File) error {
	task.setupCalls++
	return errors.New("test stops before creating a VM")
}

func (task *vtpmTestTask) Create(string, string, *types.DomainConfig) (int, error) {
	task.createCalls++
	return 0, errors.New("test must not create a VM")
}

type vtpmTestHypervisor struct {
	hypervisor.Hypervisor
	task types.Task
}

func (h *vtpmTestHypervisor) Task(*types.DomainStatus) types.Task { return h.task }

func TestVirtualTPMStartupRetries(t *testing.T) {
	failure := errors.New("launch timed out")
	for _, tc := range []struct {
		name     string
		failures int
		err      error
		attempts int
		wantErr  error
	}{
		{"first attempt", 0, failure, 1, nil},
		{"second attempt", 1, failure, 2, nil},
		{"third attempt", 2, failure, 3, nil},
		{"exhausted", 5, failure, 3, failure},
		{"unsupported", 5, fmt.Errorf("task: %w", hypervisor.ErrVirtualTPMUnsupported), 1,
			hypervisor.ErrVirtualTPMUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &vtpmTestTask{failures: tc.failures, err: tc.err}
			err := setupVirtualTPM(task, "test-domain", nil, 0)
			wantCleanup := 0
			if tc.wantErr == failure {
				wantCleanup = 1
			}
			if task.terminateCalls != wantCleanup {
				t.Fatalf("cleanup calls=%d, want %d", task.terminateCalls, wantCleanup)
			}
			if !errors.Is(err, tc.wantErr) || task.attempts != tc.attempts {
				t.Fatalf("attempts=%d, error=%v; want attempts=%d, error=%v",
					task.attempts, err, tc.attempts, tc.wantErr)
			}
		})
	}
}

func TestVirtualTPMFailureStopsActivation(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("bootRetry=%v", retry), func(t *testing.T) {
			null, err := hypervisor.GetHypervisor("null")
			if err != nil {
				t.Fatal(err)
			}
			task := &vtpmTestTask{Task: null.Task(&types.DomainStatus{}),
				failures: 10, err: errors.New("launch timed out")}
			savedHyper, savedDir := hyper, domDirname
			hyper = &vtpmTestHypervisor{Hypervisor: null, task: task}
			domDirname = t.TempDir()
			t.Cleanup(func() { hyper, domDirname = savedHyper, savedDir })
			config := types.DomainConfig{
				UUIDandVersion: types.UUIDandVersion{UUID: uuid.FromStringOrNil("63a15811-ea33-4f4d-aa25-885fc0dd7234")},
				Activate:       true,
				VmConfig:       types.VmConfig{VirtualizationMode: types.HVM},
			}
			ctx := newRetryBootContext(t, &types.AssignableAdapters{Initialized: true},
				&mapSubscription{items: map[string]interface{}{config.Key(): config}})
			ctx.ps = pubsub.New(pubsub.NewMemoryDriver(), logger, log)
			status := &types.DomainStatus{UUIDandVersion: config.UUIDandVersion,
				DomainName: config.GetTaskName(), VmConfig: config.VmConfig, BootFailed: retry}
			if retry {
				maybeRetryBoot(ctx, status)
			} else {
				doActivate(ctx, config, status)
			}
			if task.attempts != 3 || task.setupCalls != 0 || task.createCalls != 0 {
				t.Fatalf("attempts=%d, Setup calls=%d, Create calls=%d",
					task.attempts, task.setupCalls, task.createCalls)
			}
			if status.Activated || status.VirtualTPM || !status.BootFailed || !status.HasError() {
				t.Fatalf("unexpected domain status: %+v", status)
			}
			published, err := ctx.pubDomainStatus.Get(config.Key())
			if err != nil || !strings.Contains(published.(types.DomainStatus).Error, "after 3 attempts") {
				t.Fatalf("startup failure was not published: %v, %v", published, err)
			}
			maybeRetryBoot(ctx, status)
			if task.attempts != 3 {
				t.Fatal("boot retry did not respect the cooldown")
			}
		})
	}
}

func TestVirtualTPMSkippedActivation(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("disabled=%v", disabled), func(t *testing.T) {
			null, err := hypervisor.GetHypervisor("null")
			if err != nil {
				t.Fatal(err)
			}
			task := &vtpmTestTask{Task: null.Task(&types.DomainStatus{}),
				failures: 10, err: hypervisor.ErrVirtualTPMUnsupported}
			savedHyper, savedDir := hyper, domDirname
			hyper = &vtpmTestHypervisor{Hypervisor: null, task: task}
			domDirname = t.TempDir()
			t.Cleanup(func() { hyper, domDirname = savedHyper, savedDir })
			config := types.DomainConfig{
				UUIDandVersion: types.UUIDandVersion{UUID: uuid.FromStringOrNil("63a15811-ea33-4f4d-aa25-885fc0dd7234")},
				Activate:       true,
				VmConfig:       types.VmConfig{VirtualizationMode: types.HVM, DisableVirtualTPM: disabled},
			}
			ctx := newRetryBootContext(t, &types.AssignableAdapters{Initialized: true},
				&mapSubscription{items: map[string]interface{}{config.Key(): config}})
			ctx.ps = pubsub.New(pubsub.NewMemoryDriver(), logger, log)
			status := &types.DomainStatus{UUIDandVersion: config.UUIDandVersion,
				DomainName: config.GetTaskName(), VmConfig: config.VmConfig}
			doActivate(ctx, config, status)
			wantAttempts := 1
			if disabled {
				wantAttempts = 0
			}
			if task.attempts != wantAttempts || task.setupCalls != 1 || status.VirtualTPM || status.BootFailed {
				t.Fatalf("attempts=%d, Setup calls=%d, status=%+v", task.attempts, task.setupCalls, status)
			}
		})
	}
}

func TestVirtualTPMCleanupFailureReported(t *testing.T) {
	launchErr := errors.New("launch timed out")
	cleanupErr := errors.New("terminate timed out")
	task := &vtpmTestTask{failures: 3, err: launchErr, terminateErr: cleanupErr}
	err := setupVirtualTPM(task, "test-domain", nil, 0)
	if !errors.Is(err, launchErr) || !errors.Is(err, cleanupErr) || task.terminateCalls != 1 {
		t.Fatalf("cleanup calls=%d, error=%v", task.terminateCalls, err)
	}
}
