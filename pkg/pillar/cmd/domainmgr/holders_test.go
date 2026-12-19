// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"slices"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/cpuallocator"
	"github.com/lf-edge/eve/pkg/pillar/cputopology"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// adapterApp is an app configured with the adapter eth1.
func adapterApp(name string, holder bool) types.AppCPUDemand {
	return types.AppCPUDemand{
		UUID:          uuid.NewV5(uuid.NamespaceOID, name),
		DisplayName:   name,
		Holder:        holder,
		IoAdapterList: []types.IoAdapter{{Type: types.IoNetEth, Name: "eth1"}},
	}
}

// adapterContext is a device with the free adapter eth1, and the given
// demand set.
func adapterContext(t *testing.T, set types.CPUDemandSet) *domainContext {
	t.Helper()
	ps := testPubSub(t)
	pubCap := testPublication(t, ps, types.Capabilities{})
	if err := pubCap.Publish("global", types.Capabilities{IOVirtualization: true}); err != nil {
		t.Fatal(err)
	}
	return &domainContext{
		assignableAdapters: &types.AssignableAdapters{IoBundleList: []types.IoBundle{{
			Phylabel:        "eth1",
			Logicallabel:    "eth1",
			Type:            types.IoNetEth,
			AssignmentGroup: "eth1",
			PciLong:         "0000:06:00.0",
		}}},
		pubAssignableAdapters: testPublication(t, ps, types.AssignableAdapters{}),
		pubCapabilities:       pubCap,
		subCPUDemandSet:       testDemandSetSub(t, ps, set),
	}
}

func domainConfigOf(app types.AppCPUDemand) types.DomainConfig {
	return types.DomainConfig{
		UUIDandVersion: types.UUIDandVersion{UUID: app.UUID},
		DisplayName:    app.DisplayName,
		IoAdapterList:  app.IoAdapterList,
	}
}

// An adapter a holder is configured with is kept for it: an app that does not
// hold its resources waits, with a warning naming the holder, and the holder
// gets the adapter when it starts.
func TestAnAdapterIsKeptForItsHolder(t *testing.T) {
	holder, other := adapterApp("holder", true), adapterApp("other", false)
	ctx := adapterContext(t, types.CPUDemandSet{
		Apps: []types.AppCPUDemand{holder, other}, Complete: true,
	})
	adapter := &ctx.assignableAdapters.IoBundleList[0]

	description := reserveAdapters(ctx, domainConfigOf(other))
	if description == nil {
		t.Fatal("the adapter went to an app that is not a holder")
	}
	if description.ErrorSeverity != types.ErrorSeverityWarning ||
		!strings.Contains(description.Error, "kept for holder") {
		t.Errorf("want a warning naming the holder, got %v %q",
			description.ErrorSeverity, description.Error)
	}
	if adapter.UsedByUUID != nilUUID {
		t.Fatalf("the refused app reserved the adapter: %s", adapter.UsedByUUID)
	}

	if description := reserveAdapters(ctx, domainConfigOf(holder)); description != nil {
		t.Fatalf("the holder was refused its adapter: %q", description.Error)
	}
	if adapter.UsedByUUID != holder.UUID {
		t.Errorf("the adapter should be reserved for the holder, got %s", adapter.UsedByUUID)
	}
}

// Among holders, the first to start gets an adapter they share, as for any
// app: none is kept waiting for the other.
func TestHoldersShareAnAdapterFirstComeFirstServed(t *testing.T) {
	first, second := adapterApp("first", true), adapterApp("second", true)
	ctx := adapterContext(t, types.CPUDemandSet{
		Apps: []types.AppCPUDemand{first, second}, Complete: true,
	})
	if description := reserveAdapters(ctx, domainConfigOf(second)); description != nil {
		t.Fatalf("a holder was refused a free adapter: %q", description.Error)
	}
	if got := ctx.assignableAdapters.IoBundleList[0].UsedByUUID; got != second.UUID {
		t.Errorf("the adapter should be reserved for the holder that started, got %s", got)
	}
}

// An app that does not hold its resources keeps nothing for itself: the
// first app to start gets the adapter.
func TestOnlyHoldersKeepAnAdapter(t *testing.T) {
	first, second := adapterApp("first", false), adapterApp("second", false)
	ctx := adapterContext(t, types.CPUDemandSet{
		Apps: []types.AppCPUDemand{first, second}, Complete: true,
	})
	if description := reserveAdapters(ctx, domainConfigOf(second)); description != nil {
		t.Fatalf("an adapter was kept for an app that is not a holder: %q", description.Error)
	}
}

// Until the demand set is complete a holder may still be unknown, so an app
// that is not a holder gets no adapter; a holder does.
func TestAdaptersWaitForTheDemandSet(t *testing.T) {
	holder, other := adapterApp("holder", true), adapterApp("other", false)
	holder.IoAdapterList = nil // no adapter to keep: only the wait applies
	ctx := adapterContext(t, types.CPUDemandSet{Apps: []types.AppCPUDemand{holder, other}})

	description := reserveAdapters(ctx, domainConfigOf(other))
	if description == nil || description.ErrorSeverity != types.ErrorSeverityNotice {
		t.Fatalf("want a notice to wait for the demand set, got %+v", description)
	}
	if got := ctx.assignableAdapters.IoBundleList[0].UsedByUUID; got != nilUUID {
		t.Fatalf("the waiting app reserved the adapter: %s", got)
	}

	holder.IoAdapterList = other.IoAdapterList
	if description := reserveAdapters(ctx, domainConfigOf(holder)); description != nil {
		t.Fatalf("a holder must not wait for the demand set: %q", description.Error)
	}
}

// A native container's ethernet adapter is kept for a holder as well.
func TestANativeContainersAdapterIsKeptForItsHolder(t *testing.T) {
	holder, other := adapterApp("holder", true), adapterApp("other", false)
	ctx := adapterContext(t, types.CPUDemandSet{
		Apps: []types.AppCPUDemand{holder, other}, Complete: true,
	})
	config := domainConfigOf(other)
	config.VirtualizationMode = types.NOHYPER
	if description := reserveAdapters(ctx, config); description == nil {
		t.Fatal("the adapter went to a native container that is not a holder")
	}
}

// After a reboot the app that held its CPUs is planned onto them again,
// whichever app's identity sorts first; the other one stays refused.
func TestHoldersArePlannedFirst(t *testing.T) {
	oneCore := cputopology.Build([]cputopology.CPU{
		{ID: 0, Socket: 0, Core: 0, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
		{ID: 1, Socket: 0, Core: 0, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
	})
	for _, tc := range []struct {
		name, holder string
		configured   bool // the apps' DomainConfigs are published too
	}{{"a", "a", false}, {"b", "b", false}, {"a configured", "a", true}, {"b configured", "b", true}} {
		t.Run(tc.name, func(t *testing.T) {
			demands := []types.AppCPUDemand{wholeCoreDemand("a", 2), wholeCoreDemand("b", 2)}
			configs := newConfigSubscription()
			for i := range demands {
				demands[i].Holder = demands[i].DisplayName == tc.holder
				if tc.configured {
					configs.items[runningConfig(demands[i]).Key()] = runningConfig(demands[i])
				}
			}
			placer, err := cpuallocator.NewPlacer(oneCore, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx := placementContext(t, &domainContext{
				cpuPlacement:                newCPUPlacement(placer),
				subCPUDemandSet:             testCPUDemandSub(t, testPubSub(t), demands...),
				subDomainConfig:             configs,
				cpuTopologyPinningSupported: true,
			})
			ctx.cpuPlacement.inputsChanged(ctx)
			plan := planFor(placer, plannedIntents(ctx, ctx.cpuPlacement.heldAtBoot))
			for _, demand := range demands {
				placed := plan[demand.UUID].Status == cpuallocator.Success
				if placed != demand.Holder {
					t.Errorf("%s: placed %v, want %v (%s)", demand.DisplayName,
						placed, demand.Holder, plan[demand.UUID].Message)
				}
			}
		})
	}
}

// Only the holders from before the boot are planned first. An app that starts
// in this boot on the CPUs the plan gave it, and so becomes a holder, does not
// move up: the plan it started from, and every other app's, stays as it is. A
// holder from before the boot that stops holding is not planned first again,
// even once it holds again.
func TestOnlyHoldersFromBeforeTheBootArePlannedFirst(t *testing.T) {
	twoCores := cputopology.Build([]cputopology.CPU{
		{ID: 0, Socket: 0, Core: 0, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
		{ID: 1, Socket: 0, Core: 0, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
		{ID: 2, Socket: 0, Core: 1, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
		{ID: 3, Socket: 0, Core: 1, NUMA: 0, L3: cputopology.CacheID{ID: 0, Known: true}},
	})
	whole := wholeCoreDemand("whole", 2)
	thread := types.AppCPUDemand{
		UUID:         uuid.NewV5(uuid.NamespaceOID, "thread"),
		DisplayName:  "thread",
		VCpus:        1,
		CPUPlacement: types.CPUPlacementPolicy{Policy: types.CPUPolicyDedicated, Pinned: true},
	}
	boot := func(threadHolds bool) (*domainContext, *configSubscription) {
		placer, err := cpuallocator.NewPlacer(twoCores, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		demands := newConfigSubscription()
		ctx := placementContext(t, &domainContext{
			cpuPlacement:                newCPUPlacement(placer),
			subCPUDemandSet:             demands,
			cpuTopologyPinningSupported: true,
		})
		setThreadHolds(ctx, demands, whole, thread, threadHolds)
		return ctx, demands
	}
	cpus := func(ctx *domainContext, demand types.AppCPUDemand) []cputopology.LCPU {
		result := planFor(ctx.cpuPlacement.placer, plannedIntents(ctx, ctx.cpuPlacement.heldAtBoot))[demand.UUID]
		if result.Status != cpuallocator.Success {
			t.Fatalf("%s not placed: %s", demand.DisplayName, result.Message)
		}
		return result.Assignment.CPUs()
	}

	ctx, demands := boot(false)
	wholeCPUs, threadCPUs := cpus(ctx, whole), cpus(ctx, thread)
	setThreadHolds(ctx, demands, whole, thread, true)
	if got := cpus(ctx, whole); !slices.Equal(got, wholeCPUs) {
		t.Errorf("whole moved from %v to %v when thread started", wholeCPUs, got)
	}
	if got := cpus(ctx, thread); !slices.Equal(got, threadCPUs) {
		t.Errorf("thread moved from %v to %v when it started", threadCPUs, got)
	}

	ctx, demands = boot(true)
	if got := cpus(ctx, thread); !slices.Equal(got, wholeCPUs[:1]) {
		t.Errorf("after the reboot thread is planned on %v, want %v first", got, wholeCPUs[:1])
	}
	setThreadHolds(ctx, demands, whole, thread, false)
	setThreadHolds(ctx, demands, whole, thread, true)
	if got := cpus(ctx, whole); !slices.Equal(got, wholeCPUs) {
		t.Errorf("thread stayed first after it stopped holding: whole is on %v, want %v",
			got, wholeCPUs)
	}
}

// setThreadHolds publishes a complete demand set of whole and thread, with
// thread holding its resources or not, the way zedmanager does.
func setThreadHolds(ctx *domainContext, demands *configSubscription,
	whole, thread types.AppCPUDemand, holds bool) {
	thread.Holder = holds
	demands.items["global"] = types.CPUDemandSet{
		Apps: []types.AppCPUDemand{whole, thread}, Complete: true,
	}
	ctx.cpuPlacement.inputsChanged(ctx)
}

// The holders from before the boot are taken from the first complete demand
// set: an incomplete one may lack holders whose config has not arrived yet.
func TestHoldersAtBootComeFromTheFirstCompleteSet(t *testing.T) {
	a, b := adapterApp("a", true), adapterApp("b", true)
	c := &cpuPlacement{}
	c.followHoldersLocked(types.CPUDemandSet{Apps: []types.AppCPUDemand{a}})
	if c.heldAtBoot != nil {
		t.Fatalf("an incomplete set gave holders %v", c.heldAtBoot)
	}
	c.followHoldersLocked(types.CPUDemandSet{Complete: true, Apps: []types.AppCPUDemand{a, b}})
	if !c.heldAtBoot[a.UUID] || !c.heldAtBoot[b.UUID] {
		t.Fatalf("holders at boot %v, want a and b", c.heldAtBoot)
	}
	b.Holder = false
	c.followHoldersLocked(types.CPUDemandSet{Complete: true, Apps: []types.AppCPUDemand{a, b}})
	b.Holder = true
	c.followHoldersLocked(types.CPUDemandSet{Complete: true, Apps: []types.AppCPUDemand{a, b}})
	if !c.heldAtBoot[a.UUID] || c.heldAtBoot[b.UUID] {
		t.Fatalf("holders at boot %v, want only a: b stopped holding", c.heldAtBoot)
	}
}
