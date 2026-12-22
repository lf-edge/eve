// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"net"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/stretchr/testify/assert"
)

// modify sends a changed config through handleModify, as zedagent's update
// does, and returns the status it published.
func modify(t *testing.T, ctx *zedmanagerContext, status *types.AppInstanceStatus,
	old, changed types.AppInstanceConfig) *types.AppInstanceStatus {
	t.Helper()
	publishAppInstanceStatus(ctx, status)
	useAppConfig(t, ctx, changed)
	handleModify(ctx, changed.Key(), changed, old)
	return lookupAppInstanceStatus(ctx, changed.Key())
}

// A change that waits for a restart does not hold back the rest of the
// update: a stop in the same update brings the app down, without an error.
func TestAChangeWaitingForARestartDoesNotHoldBackAStop(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	config.FixedResources.Memory = 1 << 20 // a valid config
	changed := config
	changed.FixedResources.VCpus = 4
	changed.Activate = false
	status = modify(t, ctx, status, config, changed)

	assert.False(t, lookupDomainConfig(ctx, config.Key()).Activate, "the domain is brought down")
	assert.False(t, status.HasError(), "no error")
}

// ACLs are applied at once, while the rest of the same update that needs a
// restart waits for it, reported as a warning.
func TestACLsApplyWhileTheRestWaits(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	changed := config
	changed.FixedResources.VCpus = 4
	changed.AppNetAdapterList = []types.AppNetAdapterConfig{{Name: "eth0", IntfOrder: 1,
		ACLs: []types.ACE{{RuleID: 7}}}}
	status = modify(t, ctx, status, config, changed)

	nc := lookupAppNetworkConfig(ctx, config.Key())
	if assert.NotNil(t, nc) && assert.Len(t, nc.AppNetAdapterList, 1) {
		assert.Equal(t, changed.AppNetAdapterList[0].ACLs, nc.AppNetAdapterList[0].ACLs)
	}
	assert.Equal(t, 2, lookupDomainConfig(ctx, config.Key()).VmConfig.VCpus)
	assert.Equal(t, types.ErrorSeverityWarning, status.Conditions.Pending.ErrorSeverity)
	assert.Contains(t, status.Conditions.Pending.Error, "VCpus 2 -> 4")
}

// A passthrough adapter and a network adapter changed on a running app wait
// for the restart: domainmgr and zedrouter keep being given what the
// instance runs with, and the warning names both.
func TestAdapterChangesWaitForTheRestart(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	config.IoAdapterList = append(config.IoAdapterList,
		types.IoAdapter{Type: types.IoUSBDevice, Name: "USB2"})
	config.AppNetAdapterList = []types.AppNetAdapterConfig{{Name: "eth0", IntfOrder: 1,
		AppMacAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}}
	doUpdate(ctx, config, status)

	assert.Empty(t, lookupDomainConfig(ctx, config.Key()).IoAdapterList)
	nc := lookupAppNetworkConfig(ctx, config.Key())
	if assert.NotNil(t, nc) && assert.Len(t, nc.AppNetAdapterList, 1) {
		assert.Empty(t, nc.AppNetAdapterList[0].AppMacAddr)
	}
	assert.Contains(t, status.Conditions.Pending.Error, "USB2")
	assert.Contains(t, status.Conditions.Pending.Error, "network adapter 1")
}

// The apps that waited for the whole config to start try again once it has
// arrived.
func TestAppsWaitingForTheConfigStartOnceItArrived(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.VolumeRefStatusList[0].ActiveFileLocation = "/persist/vault/volumes/test"
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	overheadPerKiB(t, 0)
	ctx.globalConfig.SetGlobalValueBool(types.IgnoreMemoryCheckForApps, false)
	ctx.globalConfig.SetGlobalValueInt(types.EveMemoryLimitInBytes, 1<<30)
	useHostMemory(t, ctx, 4096)
	useAppConfig(t, ctx, config)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.ActivateInprogress, "waits for the whole config")
	assert.NotEmpty(t, status.Conditions.Memory.Error)

	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	handleConfigRestart(ctx, 0)
	assert.True(t, ctx.checkFreedResources)
	checkRetry(ctx)
	status = lookupAppInstanceStatus(ctx, config.Key())
	assert.True(t, status.ActivateInprogress)
	assert.Empty(t, status.Conditions.Memory.Error)
}

// The memory a holder that has not started keeps for itself follows its
// config, so a change of it lets the apps waiting for memory try again.
func TestAChangeOfAHolderThatWaitsWakesTheOthers(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	status.Holder = true
	publishAppInstanceStatus(ctx, status)
	changed := config
	changed.FixedResources.Memory /= 2
	ctx.checkFreedResources = false
	modify(t, ctx, status, config, changed)
	assert.True(t, ctx.checkFreedResources)
}
