// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"net"
	"testing"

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
