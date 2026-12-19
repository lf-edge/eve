// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"fmt"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

// setCondition reports desc as the condition. The same text keeps the time
// it was first reported, so a condition worked out again on every update
// does not look new each time. The status is read back from what was
// published, whose conditions are cut when it was too large to publish whole
// (publishAppInstanceStatus): a cut text is the same text. An unset severity
// is an Error.
func setCondition(cond *types.ErrorDescription, desc types.ErrorDescription) {
	same := types.TruncateError(desc.Error, types.MaxErrorLen)
	if cond.Error != "" && (cond.Error == same ||
		cond.Error == types.TruncateError(same, types.OversizedStatusErrorLen)) {
		desc.ErrorTime = cond.ErrorTime
	}
	cond.SetErrorDescription(desc)
}

// clearCondition clears the condition and tells whether it was set.
func clearCondition(cond *types.ErrorDescription) bool {
	if cond.Error == "" {
		return false
	}
	*cond = types.ErrorDescription{}
	return true
}

// showTopCondition writes the condition that wins into the status's error,
// which is what diag and the monitor read: the highest severity, and among
// equal severities the first one in AppInstanceConditions. The others show as
// soon as it clears.
func showTopCondition(status *types.AppInstanceStatus) {
	active := status.Conditions.Active()
	if len(active) == 0 {
		status.ClearErrorWithSource()
		return
	}
	status.ErrorDescription = active[0].ErrorDescription
	status.ErrorSourceType = active[0].Source
}

// updateConfigCondition works out what is wrong with the app's config: the
// errors zedagent found parsing it and invalid resources are Errors, too many
// snapshots requested is a Warning (none is created or deleted).
func updateConfigCondition(status *types.AppInstanceStatus, config types.AppInstanceConfig) {
	var allErrors string
	for _, errStr := range config.Errors {
		allErrors += errStr + "\n"
	}
	if config.FixedResources.Memory == 0 {
		allErrors += "Invalid Memory Size - 0\n"
	}
	if config.FixedResources.VCpus == 0 {
		allErrors += "Invalid Cpu count - 0\n"
	}
	switch {
	case allErrors != "":
		setCondition(&status.Conditions.Config, types.ErrorDescription{Error: allErrors})
	case tooManySnapshots(config):
		setCondition(&status.Conditions.Config, types.ErrorDescription{
			Error: fmt.Sprintf("Too many snapshots requested, none is created or deleted. Max allowed: %d",
				config.Snapshot.MaxSnapshots),
			ErrorSeverity: types.ErrorSeverityWarning,
		})
	default:
		clearCondition(&status.Conditions.Config)
	}
}

// updateSnapshotCondition reports the newest failure among the app's
// snapshots, which each carry their own error too; it clears once no
// snapshot of the app has one.
func updateSnapshotCondition(status *types.AppInstanceStatus) {
	var newest *types.ErrorDescription
	for i := range status.SnapStatus.Snapshots {
		e := &status.SnapStatus.Snapshots[i].Error
		if e.Error != "" && (newest == nil || e.ErrorTime.After(newest.ErrorTime)) {
			newest = e
		}
	}
	if newest == nil {
		clearCondition(&status.Conditions.Snapshot)
		return
	}
	setCondition(&status.Conditions.Snapshot, *newest)
}
