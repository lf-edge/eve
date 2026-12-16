// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/stretchr/testify/assert"
)

const testUnmetCondition = "timed out waiting for the condition (last unmet " +
	"condition: longhorn not ready: daemonset:longhorn-manager not running on node)"

// A node whose cluster storage never came up must say so, and name the gate it
// was still waiting on. Reporting success here is indistinguishable, to
// everything outside volumemgr, from a node that is genuinely healthy.
func TestVolumeMgrStatusReportsUnmetCondition(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	ctx.setStorageReadiness(types.StorageStateNotReady, testUnmetCondition)
	status := ctx.volumeMgrStatus(diskSpace{remaining: 1024})
	assert.False(t, status.Initialized)
	assert.Equal(t, types.StorageStateNotReady, status.StorageState)
	assert.Equal(t, testUnmetCondition, status.UnmetCondition)
	assert.Equal(t, uint64(1024), status.RemainingSpace)
}

// The values that RemainingSpace was derived from are reported next to it, so
// that a device in or out of MaintenanceMode can be explained from its status.
func TestVolumeMgrStatusReportsSpaceInputs(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	status := ctx.volumeMgrStatus(diskSpace{
		admission: 100, remaining: 300, trimmable: 250, poolAvail: 400})
	assert.Equal(t, uint64(300), status.RemainingSpace)
	assert.Equal(t, uint64(100), status.AdmissionRemainingSpace)
	assert.Equal(t, uint64(250), status.TrimmableSpace)
	assert.Equal(t, uint64(400), status.ZFSPoolAvailable)
}

func TestVolumeMgrStatusReportsStorageReady(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	ctx.setStorageReadiness(types.StorageStateReady, "")
	status := ctx.volumeMgrStatus(diskSpace{remaining: 1024})
	assert.True(t, status.Initialized)
	assert.Equal(t, types.StorageStateReady, status.StorageState)
	assert.Empty(t, status.UnmetCondition)
}

// A node Longhorn is kept off, such as a tie-breaker, cannot create app
// volumes, so it is not Initialized, but it says why in StorageState.
func TestVolumeMgrStatusReportsStorageNotHosted(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	ctx.setStorageReadiness(types.StorageStateNotHosted, "longhorn does not run on this node")
	status := ctx.volumeMgrStatus(diskSpace{remaining: 1024})
	assert.False(t, status.Initialized)
	assert.Equal(t, types.StorageStateNotHosted, status.StorageState)
}

// While the EVE-k cluster-storage wait is still running the status must already
// say what is outstanding: the wait can last tens of minutes, and a node that
// reports nothing is indistinguishable from one that never started.
func TestVolumeMgrStatusReportsPendingWait(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	ctx.setStorageReadiness(types.StorageStateNotReady, storageWaitPending)
	status := ctx.volumeMgrStatus(diskSpace{remaining: 1024})
	assert.False(t, status.Initialized)
	assert.Equal(t, storageWaitPending, status.UnmetCondition)
}

// setStorageReadiness must not block when nothing is draining the trigger, so a
// verdict recorded before the status task runs cannot wedge startup.
func TestSetStorageReadinessNeverBlocks(t *testing.T) {
	ctx := volumemgrContext{statusTrigger: make(chan struct{}, 1)}
	ctx.setStorageReadiness(types.StorageStateNotReady, testUnmetCondition)
	ctx.setStorageReadiness(types.StorageStateReady, "")
	state, unmet := ctx.storageReadiness()
	assert.Equal(t, types.StorageStateReady, state)
	assert.Empty(t, unmet)
}

// A node that served volumes in single-node mode has storage cached as ready,
// and pillar survives the single->cluster transition. While kube-init still has
// to recycle the controllers, that cache must not let a volume create through,
// and it must be dropped so the next probe waits for the recycled controllers.
func TestClusterStorageReadyDropsCacheWhileRestartPending(t *testing.T) {
	savedCache, savedAt, savedPending := clusterStorageReadyCache,
		clusterStorageReadyCheckAt, controllerRestartPending
	t.Cleanup(func() {
		clusterStorageReadyCache, clusterStorageReadyCheckAt = savedCache, savedAt
		controllerRestartPending = savedPending
	})

	ctx := &volumemgrContext{hvTypeKube: true}
	clusterStorageReadyCache = true
	clusterStorageReadyCheckAt = time.Now()

	controllerRestartPending = func() bool { return true }
	assert.False(t, clusterStorageReady(ctx))
	assert.False(t, clusterStorageReadyCache, "cache kept while the recycle is pending")

	// Not EVE-k: never gated.
	assert.True(t, clusterStorageReady(&volumemgrContext{hvTypeKube: false}))
}

func TestClusterStorageReadyUsesCacheWhenNothingPending(t *testing.T) {
	savedCache, savedPending := clusterStorageReadyCache, controllerRestartPending
	t.Cleanup(func() {
		clusterStorageReadyCache = savedCache
		controllerRestartPending = savedPending
	})

	clusterStorageReadyCache = true
	controllerRestartPending = func() bool { return false }
	assert.True(t, clusterStorageReady(&volumemgrContext{hvTypeKube: true}))
}
