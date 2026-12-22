// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/stretchr/testify/assert"
)

// A condition worked out again on every update keeps the time it was first
// reported; only new text is new.
func TestSetConditionKeepsTheFirstTime(t *testing.T) {
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var cond types.ErrorDescription

	setCondition(&cond, types.ErrorDescription{Error: "volume failed", ErrorTime: first})
	assert.Equal(t, types.ErrorSeverityError, cond.ErrorSeverity, "an unset severity is an Error")

	setCondition(&cond, types.ErrorDescription{Error: "volume failed",
		ErrorTime: first.Add(time.Hour), ErrorSeverity: types.ErrorSeverityWarning})
	assert.Equal(t, first, cond.ErrorTime)
	assert.Equal(t, types.ErrorSeverityWarning, cond.ErrorSeverity, "the rest follows the source")

	setCondition(&cond, types.ErrorDescription{Error: "volume still failing"})
	assert.WithinDuration(t, time.Now(), cond.ErrorTime, time.Minute)

	assert.True(t, clearCondition(&cond))
	assert.Empty(t, cond.Error)
	assert.False(t, clearCondition(&cond), "nothing left to clear")
}

// The status shows the most severe condition, the first one in
// AppInstanceConditions among equal severities, and the next one as soon as
// it clears.
func TestTheStatusShowsTheTopCondition(t *testing.T) {
	status := &types.AppInstanceStatus{}
	setCondition(&status.Conditions.Pending, types.ErrorDescription{Error: "restart required",
		ErrorSeverity: types.ErrorSeverityWarning})
	setCondition(&status.Conditions.Volumes, types.ErrorDescription{Error: "volume failed"})
	setCondition(&status.Conditions.Config, types.ErrorDescription{Error: "too many snapshots",
		ErrorSeverity: types.ErrorSeverityWarning})

	showTopCondition(status)
	assert.Equal(t, "volume failed", status.Error)
	assert.Equal(t, "Volumes", status.ErrorSourceType)

	clearCondition(&status.Conditions.Volumes)
	showTopCondition(status)
	assert.Equal(t, "too many snapshots", status.Error)
	assert.Equal(t, types.ErrorSeverityWarning, status.ErrorSeverity)

	clearCondition(&status.Conditions.Config)
	clearCondition(&status.Conditions.Pending)
	showTopCondition(status)
	assert.False(t, status.HasError())
	assert.Empty(t, status.ErrorSourceType)
}

// Each source clears only its own condition: an update that finds the
// volumes fine must not take away what another source reported, as doInstall
// did when it cleared the whole error.
func TestAWarningOutlivesAnUpdateOfAnotherSource(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	setCondition(&status.Conditions.Rollback, types.ErrorDescription{
		Error: "triggerRollback failed", ErrorSeverity: types.ErrorSeverityWarning})

	doUpdate(ctx, config, status)
	assert.NotEmpty(t, ctx.pubAppNetworkConfig.GetAll(), "the update went past the volumes")
	publishAppInstanceStatus(ctx, status)

	published := lookupAppInstanceStatus(ctx, config.Key())
	assert.Equal(t, "triggerRollback failed", published.Error)
	assert.Equal(t, "Rollback", published.ErrorSourceType)
}

// The memory condition says the app waits for memory; once the app goes
// ahead it is gone.
func TestTheMemoryConditionClearsWhenTheAppGoesAhead(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	setCondition(&status.Conditions.Memory, types.ErrorDescription{
		Error: "Remaining memory bytes 1 app instance needs 2", ErrorSeverity: types.ErrorSeverityWarning})

	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress)
	assert.Empty(t, status.Conditions.Memory.Error)
}

// An app that is halted while it waits for memory no longer waits.
func TestTheMemoryConditionClearsWhenTheAppIsHalted(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	setCondition(&status.Conditions.Memory, types.ErrorDescription{
		Error: "Remaining memory bytes 1 app instance needs 2", ErrorSeverity: types.ErrorSeverityWarning})

	config.Activate = false
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress)
	assert.Empty(t, status.Conditions.Memory.Error)
}

// The summary counts an app with an error and one that only waits apart, so
// that a waiting app does not turn the LED solid red.
func TestTheSummaryCountsErrorsAndWarningsApart(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	summary := func() types.AppInstanceSummary {
		t.Helper()
		publishAppInstanceSummary(ctx)
		items := ctx.pubAppInstanceSummary.GetAll()
		assert.Len(t, items, 1)
		for _, item := range items {
			return item.(types.AppInstanceSummary)
		}
		return types.AppInstanceSummary{}
	}

	setCondition(&status.Conditions.Pending, types.ErrorDescription{Error: "restart required",
		ErrorSeverity: types.ErrorSeverityWarning})
	publishAppInstanceStatus(ctx, status)
	got := summary()
	assert.Equal(t, types.AppCount(0), got.TotalError)
	assert.Equal(t, types.AppCount(1), got.TotalWarning)

	setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: "boot failed"})
	publishAppInstanceStatus(ctx, status)
	got = summary()
	assert.Equal(t, types.AppCount(1), got.TotalError)
	assert.Equal(t, types.AppCount(0), got.TotalWarning, "an app is counted once, by its top condition")
}

// The Snapshot condition shows the newest failure among the app's snapshots,
// with the time it failed, and clears once no snapshot has one.
func TestTheSnapshotConditionShowsTheNewestFailure(t *testing.T) {
	older := time.Now().Add(-time.Hour)
	newer := time.Now()
	status := types.AppInstanceStatus{}
	status.SnapStatus.Snapshots = []types.SnapshotInstanceStatus{
		{Error: types.ErrorDescription{Error: "older failure", ErrorTime: older}},
		{Error: types.ErrorDescription{Error: "newer failure", ErrorTime: newer}},
		{},
	}
	updateSnapshotCondition(&status)
	assert.Equal(t, "newer failure", status.Conditions.Snapshot.Error)
	assert.Equal(t, newer, status.Conditions.Snapshot.ErrorTime)

	for i := range status.SnapStatus.Snapshots {
		status.SnapStatus.Snapshots[i].Error = types.ErrorDescription{}
	}
	updateSnapshotCondition(&status)
	assert.Empty(t, status.Conditions.Snapshot.Error)
}

// A condition keeps its time when the same text comes back cut, as it does
// from a status that was too large to publish whole.
func TestSetConditionKeepsTheTimeOfACutText(t *testing.T) {
	long := strings.Repeat("x", types.OversizedStatusErrorLen*2)
	first := time.Now().Add(-time.Hour)
	cond := types.ErrorDescription{
		Error:     types.TruncateError(long, types.OversizedStatusErrorLen),
		ErrorTime: first,
	}
	setCondition(&cond, types.ErrorDescription{Error: long})
	assert.Equal(t, first, cond.ErrorTime)
	assert.Equal(t, types.TruncateError(long, types.MaxErrorLen), cond.Error)

	setCondition(&cond, types.ErrorDescription{Error: "other"})
	assert.NotEqual(t, first, cond.ErrorTime)
}

// Once a purge has brought a crashed domain down, the domain's and the
// network's errors are gone: they no longer say anything about the app.
func TestADomainThatIsDownLeavesNoDomainError(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: "domain crashed"})
	setCondition(&status.Conditions.Network, types.ErrorDescription{Error: "no bridge"})
	changed, done := doInactivate(ctx, config.UUIDandVersion.UUID, status)
	assert.True(t, changed)
	assert.True(t, done)
	assert.Empty(t, status.Conditions.Domain.Error)
	assert.Empty(t, status.Conditions.Network.Error)
}
