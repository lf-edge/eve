// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/stretchr/testify/assert"
)

// runningTestApp makes the app of the rollback tests one that runs.
func runningTestApp(t *testing.T) (*zedmanagerContext, types.AppInstanceConfig) {
	ctx, config := newRollbackTestContext(t)
	config.Activate = true
	useAppConfig(t, ctx, config)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.Activated = true
	status.PurgeInprogress = types.NotInprogress
	status.SnapStatus.RollbackInProgress = false
	publishAppInstanceStatus(ctx, status)
	return ctx, config
}

// A guest whose filesystems may be frozen cannot work. EVE does not wait for
// the user: a restart of the app ends it.
func TestAppWithAGuestThatMayBeFrozenIsRestarted(t *testing.T) {
	ctx, config := runningTestApp(t)
	frozen := types.GuestFrozenStatus{AppUUID: config.UUIDandVersion.UUID}
	frozen.SetErrorDescription(types.ErrorDescription{Error: "may still be frozen"})

	handleGuestFrozenStatusImpl(ctx, frozen.Key(), frozen)
	status := lookupAppInstanceStatus(ctx, config.Key())
	assert.NotEqual(t, types.NotInprogress, status.RestartInprogress)
	assert.False(t, status.RestartStartedAt.IsZero())
	assert.False(t, status.HasError(), "the app has no error to wait on")
}

func TestAppThatIsDownIsNotRestartedForItsGuest(t *testing.T) {
	ctx, config := runningTestApp(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.Activated = false
	publishAppInstanceStatus(ctx, status)
	frozen := types.GuestFrozenStatus{AppUUID: config.UUIDandVersion.UUID}

	handleGuestFrozenStatusImpl(ctx, frozen.Key(), frozen)
	assert.Equal(t, types.NotInprogress, lookupAppInstanceStatus(ctx, config.Key()).RestartInprogress)
}
