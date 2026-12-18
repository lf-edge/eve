// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/stretchr/testify/assert"
)

func TestFixedResourcesChanges(t *testing.T) {
	base := types.VmConfig{
		Memory:       1024 * 1024,
		VCpus:        1,
		VncPasswd:    "secret-1",
		CPUs:         []uint32{1},
		CPUPlacement: types.CPUPlacementPolicy{Policy: types.CPUPolicyHousekeeping},
	}
	tests := []struct {
		name   string
		change func(*types.VmConfig)
		want   []string
	}{
		{"nothing", func(*types.VmConfig) {}, nil},
		{"a number shows both values", func(c *types.VmConfig) { c.VCpus = 2 },
			[]string{"VCpus 1 -> 2"}},
		{"an enum inside a struct shows its path and names",
			func(c *types.VmConfig) {
				c.CPUPlacement.Policy = types.CPUPolicyDedicated
				c.CPUPlacement.Pinned = true
			},
			[]string{"CPUPlacement.Policy housekeeping -> dedicated",
				"CPUPlacement.Pinned false -> true"}},
		{"a string is named, never shown", func(c *types.VmConfig) { c.VncPasswd = "secret-2" },
			[]string{"VncPasswd"}},
		{"a list is named once", func(c *types.VmConfig) { c.CPUs = []uint32{2, 3, 4} },
			[]string{"CPUs"}},
		{"several, in field order",
			func(c *types.VmConfig) { c.CPUPlacement.Policy = types.CPUPolicyDedicated; c.Memory *= 2 },
			[]string{"Memory 1048576 -> 2097152", "CPUPlacement.Policy housekeeping -> dedicated"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := base
			changed.CPUs = append([]uint32(nil), base.CPUs...)
			tt.change(&changed)
			assert.Equal(t, tt.want, fixedResourcesChanges(base, changed))
		})
	}
}

// Each kind of setting is named its own way; only volumes need a purge, and
// a change of ACLs alone is no pending change: zedrouter applies it at once.
func TestPendingChanges(t *testing.T) {
	volume := types.VolumeRefConfig{VolumeID: uuid.NewV5(uuid.NamespaceOID, "volume"), GenerationCounter: 1}
	usb := types.IoAdapter{Type: types.IoUSBDevice, Name: "USB2"}
	com := types.IoAdapter{Type: types.IoCom, Name: "COM1"}
	eth := types.AppNetAdapterConfig{Name: "eth0", Network: uuid.NewV5(uuid.NamespaceOID, "network"),
		AppMacAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, AppIPAddr: net.ParseIP("10.1.0.5")}
	running := types.AppInstanceRunningConfig{
		IoAdapterList:     []types.IoAdapter{com},
		AppNetAdapterList: []types.AppNetAdapterConfig{eth},
		Volumes:           []types.VolumeRefConfig{volume},
	}
	pendingOf := func(change func(*types.AppInstancePendingConfig)) types.AppInstancePendingConfig {
		pending := pendingConfig(types.AppInstanceConfig{
			IoAdapterList:       running.IoAdapterList,
			AppNetAdapterList:   running.AppNetAdapterList,
			VolumeRefConfigList: running.Volumes,
		})
		change(&pending)
		return pending
	}
	tests := []struct {
		name   string
		change func(*types.AppInstancePendingConfig)
		want   []string
		purge  bool
	}{
		{"nothing", func(*types.AppInstancePendingConfig) {}, nil, false},
		{"ACLs alone", func(p *types.AppInstancePendingConfig) {
			p.AppNetAdapterList[0].ACLs = []types.ACE{{RuleID: 1}}
		}, nil, false},
		{"a passthrough adapter by name", func(p *types.AppInstancePendingConfig) {
			p.IoAdapterList = []types.IoAdapter{usb}
		}, []string{"passthrough adapter COM1 removed", "passthrough adapter USB2 added"}, false},
		{"a network adapter by position and field, no MAC or IP shown",
			func(p *types.AppInstancePendingConfig) {
				p.AppNetAdapterList[0].AppMacAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
				p.AppNetAdapterList[0].AppIPAddr = net.ParseIP("10.1.0.6")
				p.AppNetAdapterList = append(p.AppNetAdapterList, eth)
			}, []string{"network adapter 1 AppMacAddr, AppIPAddr changed", "network adapter 2 added"}, false},
		{"volumes need a purge and come first", func(p *types.AppInstancePendingConfig) {
			p.Volumes[0].GenerationCounter++
			p.Volumes = append(p.Volumes, volume)
			p.FixedResources.VCpus = 2
		}, []string{"volume 1 replaced", "volume 2 added", "VCpus 0 -> 2"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changes, purge := pendingChanges(running, pendingOf(tt.change))
			assert.Equal(t, tt.want, changes)
			assert.Equal(t, tt.purge, purge)
		})
	}
}

// A change waiting for a restart is reported, with the time it was first
// reported, through updates that change nothing else, until a restart is
// under way; once the domain came up with it nothing waits.
func TestARestartWarningLastsUntilTheRestart(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	config.FixedResources.VCpus = 4
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	pending := status.Conditions.Pending
	assert.Equal(t, "Restart required to apply the changed settings: VCpus 2 -> 4", pending.Error)
	assert.Equal(t, types.ErrorSeverityWarning, pending.ErrorSeverity)
	assert.Equal(t, "The changed settings are applied when the application is restarted",
		pending.ErrorRetryCondition)
	assert.Equal(t, pending.Error, lookupAppInstanceStatus(ctx, config.Key()).Error)

	doUpdate(ctx, config, status)
	assert.Equal(t, pending.ErrorTime, status.Conditions.Pending.ErrorTime)

	status.RestartInprogress = types.BringDown
	doUpdate(ctx, config, status)
	assert.Empty(t, status.Conditions.Pending.Error, "the restart under way applies it")

	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, true)
	doUpdate(ctx, config, status)
	assert.Equal(t, types.NotInprogress, status.RestartInprogress)
	assert.Empty(t, status.Conditions.Pending.Error)
}

// A change that is undone waits for nothing.
func TestAnUndoneChangeWaitsForNothing(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	changed := config
	changed.FixedResources.VCpus = 4
	doUpdate(ctx, changed, status)
	assert.NotEmpty(t, status.Conditions.Pending.Error)

	doUpdate(ctx, config, status)
	assert.Empty(t, status.Conditions.Pending.Error)
}

// An app that does not run starts with the change: nothing waits for a
// restart.
func TestAHaltedAppHasNoRestartWarning(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	config.Activate = false
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)

	config.FixedResources.VCpus = 4
	doUpdate(ctx, config, status)
	assert.Empty(t, status.Conditions.Pending.Error)
}

// A volume change waits for a purge, also while the app is halted; the app
// keeps running on the installed volumes meanwhile, where it used to be
// stopped with an error.
func TestAVolumeChangeWaitsForAPurge(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	config.VolumeRefConfigList = append([]types.VolumeRefConfig{}, config.VolumeRefConfigList...)
	config.VolumeRefConfigList[0].GenerationCounter++
	doUpdate(ctx, config, status)
	assert.Equal(t, "Purge required to apply the changed settings: volume 1 replaced",
		status.Conditions.Pending.Error)
	assert.Empty(t, status.Conditions.Volumes.Error)
	assert.True(t, status.Activated)

	config.Activate = false
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	assert.False(t, status.Activated)
	assert.NotEmpty(t, status.Conditions.Pending.Error, "a halted app still needs the purge")

	status.PurgeInprogress = types.DownloadAndVerify
	doUpdate(ctx, config, status)
	assert.Empty(t, status.Conditions.Pending.Error, "the purge under way applies it")
}

// No string of the settings ever reaches the warning, wherever it sits in
// VmConfig: strings such as VncPasswd are named, never shown.
func TestNoStringOfTheSettingsIsShown(t *testing.T) {
	var old, changed types.VmConfig
	fillStrings(reflect.ValueOf(&old).Elem(), "old", "")
	fillStrings(reflect.ValueOf(&changed).Elem(), "secret", "")
	report := strings.Join(fixedResourcesChanges(old, changed), "\n")
	assert.NotEmpty(t, report, "every string changed")
	assert.NotContains(t, report, "secret")
	assert.NotContains(t, report, "old-")
}

// fillStrings sets every string reachable in v, in structs, slices and maps,
// to a value naming its path.
func fillStrings(v reflect.Value, prefix, path string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(prefix + "-" + path)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fillStrings(v.Field(i), prefix, path+"."+v.Type().Field(i).Name)
			}
		}
	case reflect.Ptr:
		v.Set(reflect.New(v.Type().Elem()))
		fillStrings(v.Elem(), prefix, path)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillStrings(v.Index(0), prefix, path+"[0]")
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key := reflect.New(v.Type().Key()).Elem()
		fillStrings(key, prefix, path+".key")
		elem := reflect.New(v.Type().Elem()).Elem()
		fillStrings(elem, prefix, path+".value")
		v.SetMapIndex(key, elem)
	}
}
