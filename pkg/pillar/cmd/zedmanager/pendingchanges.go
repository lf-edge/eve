// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/google/go-cmp/cmp"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// pendingChanges lists where the pending config differs from the running
// config, and reports whether a purge is needed to apply them; otherwise a
// restart is enough. The list names settings; it shows values only for
// numbers, booleans and enums, so that no string such as VncPasswd, no MAC
// and no IP address reaches the controller.
func pendingChanges(running types.AppInstanceRunningConfig,
	pending types.AppInstancePendingConfig) (changes []string, purge bool) {
	changes = volumeChanges(running.Volumes, pending.Volumes)
	purge = len(changes) > 0
	changes = append(changes, mountDirChanges(running.Volumes, pending.Volumes)...)
	changes = append(changes, fixedResourcesChanges(running.FixedResources, pending.FixedResources)...)
	changes = append(changes, ioAdapterChanges(running.IoAdapterList, pending.IoAdapterList)...)
	changes = append(changes, netAdapterChanges(running.AppNetAdapterList, pending.AppNetAdapterList)...)
	return changes, purge
}

// updatePendingCondition reports the changes waiting for a restart or a
// purge, worked out from the current state, and whether the condition
// changed. A change that needs a restart is reported while the instance
// runs and is meant to keep running, and no restart or purge is under way:
// otherwise the next start applies it. A change that needs a purge is
// reported until a purge is under way, also for a halted app.
func updatePendingCondition(ctx *zedmanagerContext, config types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {
	before := status.Conditions.Pending
	changes, purge := pendingChanges(status.RunningConfig, pendingConfig(config))
	running := status.Activated || status.ActivateInprogress
	restartWaits := running && effectiveActivateCombined(config, ctx) &&
		status.RestartInprogress == types.NotInprogress
	switch {
	case status.PurgeInprogress != types.NotInprogress || len(changes) == 0:
		clearCondition(&status.Conditions.Pending)
	case purge:
		setCondition(&status.Conditions.Pending, types.ErrorDescription{
			Error:               "Purge required to apply the changed settings: " + strings.Join(changes, "; "),
			ErrorSeverity:       types.ErrorSeverityWarning,
			ErrorRetryCondition: "The changed settings are applied when the application is purged",
		})
	case restartWaits:
		setCondition(&status.Conditions.Pending, types.ErrorDescription{
			Error:               "Restart required to apply the changed settings: " + strings.Join(changes, "; "),
			ErrorSeverity:       types.ErrorSeverityWarning,
			ErrorRetryCondition: "The changed settings are applied when the application is restarted",
		})
	default:
		clearCondition(&status.Conditions.Pending)
	}
	if reflect.DeepEqual(before, status.Conditions.Pending) {
		return false
	}
	if status.Conditions.Pending.Error != "" {
		log.Noticef("updatePendingCondition(%s): %s", status.Key(), status.Conditions.Pending.Error)
	} else {
		log.Noticef("updatePendingCondition(%s): nothing waits", status.Key())
	}
	return true
}

// volumeChanges lists the volumes that differ, by position: a volume of
// another ID or generation is replaced. Each needs a purge.
func volumeChanges(running, pending []types.VolumeRefConfig) []string {
	var changes []string
	for i := 0; i < max(len(running), len(pending)); i++ {
		switch {
		case i >= len(running):
			changes = append(changes, fmt.Sprintf("volume %d added", i+1))
		case i >= len(pending):
			changes = append(changes, fmt.Sprintf("volume %d removed", i+1))
		case !sameVolume(running[i], pending[i]):
			changes = append(changes, fmt.Sprintf("volume %d replaced", i+1))
		}
	}
	return changes
}

// mountDirChanges lists the volumes mounted elsewhere, which a restart
// applies.
func mountDirChanges(running, pending []types.VolumeRefConfig) []string {
	var changes []string
	for i := range min(len(running), len(pending)) {
		if sameVolume(running[i], pending[i]) && running[i].MountDir != pending[i].MountDir {
			changes = append(changes, fmt.Sprintf("volume %d mount directory changed", i+1))
		}
	}
	return changes
}

// ioAdapterChanges lists the passthrough adapters that are added, removed or
// changed, by name.
func ioAdapterChanges(running, pending []types.IoAdapter) []string {
	var changes []string
	find := func(list []types.IoAdapter, adapter types.IoAdapter) *types.IoAdapter {
		for i := range list {
			if list[i].Type == adapter.Type && list[i].Name == adapter.Name {
				return &list[i]
			}
		}
		return nil
	}
	for _, adapter := range running {
		other := find(pending, adapter)
		switch {
		case other == nil:
			changes = append(changes, fmt.Sprintf("passthrough adapter %s removed", adapter.Name))
		case !reflect.DeepEqual(*other, adapter):
			changes = append(changes, fmt.Sprintf("passthrough adapter %s changed", adapter.Name))
		}
	}
	for _, adapter := range pending {
		if find(running, adapter) == nil {
			changes = append(changes, fmt.Sprintf("passthrough adapter %s added", adapter.Name))
		}
	}
	return changes
}

// netAdapterChanges lists the network adapters that are added, removed or
// changed, by position, with the names of the changed fields. ACLs are left
// out, since zedrouter applies them at once, and so is Error, which is what
// zedagent found wrong with the adapter, not a setting.
func netAdapterChanges(running, pending []types.AppNetAdapterConfig) []string {
	var changes []string
	for i := 0; i < max(len(running), len(pending)); i++ {
		switch {
		case i >= len(running):
			changes = append(changes, fmt.Sprintf("network adapter %d added", i+1))
		case i >= len(pending):
			changes = append(changes, fmt.Sprintf("network adapter %d removed", i+1))
		default:
			fields := changedFields(running[i], pending[i], "ACLs", "Error")
			if len(fields) > 0 {
				changes = append(changes, fmt.Sprintf("network adapter %d %s changed",
					i+1, strings.Join(fields, ", ")))
			}
		}
	}
	return changes
}

// changedFields names the top-level fields of two structs of the same type
// that differ, in field order, leaving out the ignored ones.
func changedFields(a, b interface{}, ignored ...string) []string {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	var fields []string
	for i := 0; i < va.NumField(); i++ {
		field := va.Type().Field(i)
		if !field.IsExported() || slices.Contains(ignored, field.Name) {
			continue
		}
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			fields = append(fields, field.Name)
		}
	}
	return fields
}

// fixedResourcesChanges names each field of FixedResources that differs, by
// its path, in field order. A number, boolean or enum also shows its old and
// new value ("VCpus 1 -> 2", "CPUPlacement.Policy housekeeping -> dedicated");
// a string or a list shows only its name, so that a value such as VncPasswd
// never reaches the controller.
func fixedResourcesChanges(oldRes, newRes types.VmConfig) []string {
	var r fixedResourcesReporter
	cmp.Equal(oldRes, newRes, cmp.Reporter(&r))
	return r.changes
}

// fixedResourcesReporter is a cmp.Reporter collecting fixedResourcesChanges.
type fixedResourcesReporter struct {
	path    cmp.Path
	seen    map[string]bool
	changes []string
}

func (r *fixedResourcesReporter) PushStep(ps cmp.PathStep) {
	r.path = append(r.path, ps)
}

func (r *fixedResourcesReporter) PopStep() {
	r.path = r.path[:len(r.path)-1]
}

func (r *fixedResourcesReporter) Report(rs cmp.Result) {
	if rs.Equal() {
		return
	}
	name := r.path.String()
	if r.seen[name] {
		return
	}
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	r.seen[name] = true
	oldVal, newVal := r.path.Last().Values()
	if inListOrMap(r.path) || !plainValue(oldVal) || !plainValue(newVal) {
		r.changes = append(r.changes, name)
		return
	}
	r.changes = append(r.changes,
		fmt.Sprintf("%s %v -> %v", name, oldVal.Interface(), newVal.Interface()))
}

// inListOrMap reports whether the path goes through a slice or map entry; such
// a field is reported once, by name.
func inListOrMap(path cmp.Path) bool {
	for _, step := range path {
		switch step.(type) {
		case cmp.SliceIndex, cmp.MapIndex:
			return true
		}
	}
	return false
}

// plainValue reports whether a value is a number, boolean or enum, whose old
// and new values can be shown.
func plainValue(v reflect.Value) bool {
	if !v.IsValid() || !v.CanInterface() {
		return false
	}
	switch v.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return true
	}
	return false
}
