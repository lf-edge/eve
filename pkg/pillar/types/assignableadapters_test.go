// Copyright (c) 2019,2021 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	zcommon "github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/sriov"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var aa = AssignableAdapters{
	Initialized: true,
	IoBundleList: []IoBundle{
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth0-1",
			Phylabel:        "eth0",
			Ifname:          "eth0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth0-1",
			Phylabel:        "eth1",
			Ifname:          "eth1",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth2",
			Phylabel:        "eth2",
			Ifname:          "eth2",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth4",
			Ifname:          "eth4",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth5",
			Ifname:          "eth5",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth6",
			Ifname:          "eth6",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth7",
			Ifname:          "eth7",
		},
	},
}

func TestLookupIoBundleGroup(t *testing.T) {
	testMatrix := map[string]struct {
		ioType             IoType
		lookupName         string
		expectedBundleName string
	}{
		"IoType: IoNetEth, LookupName: eth0-1": {
			ioType:             IoNetEth,
			lookupName:         "eth0-1",
			expectedBundleName: "eth0-1",
		},
		"IoType: IoNetEth LookupName: eth1": {
			ioType:             IoNetEth,
			lookupName:         "eth1",
			expectedBundleName: "",
		},
		"IoType: IoNetEth LookupName: eth2": {
			ioType:             IoNetEth,
			lookupName:         "eth2",
			expectedBundleName: "eth2",
		},
		"IoType: IoNetEth LookupName: eth4-7": {
			ioType:             IoNetEth,
			lookupName:         "eth4-7",
			expectedBundleName: "eth4-7",
		},
	}

	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		list := aa.LookupIoBundleGroup(test.lookupName)
		if len(list) == 0 {
			assert.Equal(t, test.expectedBundleName, "")
		} else {
			assert.Equal(t, test.expectedBundleName,
				list[0].AssignmentGroup)
		}
	}
}

func TestLookupIoBundlePhylabel(t *testing.T) {
	testMatrix := map[string]struct {
		ioType             IoType
		lookupName         string
		expectedBundleName string
	}{
		"ioType: IoNetEth, lookupName: eth1": {
			ioType:             IoNetEth,
			lookupName:         "eth1",
			expectedBundleName: "eth1",
		},
		"ioType: IoNetEth, lookupName: eth3": {
			ioType:             IoNetEth,
			lookupName:         "eth3",
			expectedBundleName: "",
		}, // No such member
		"ioType: IoNetEth, lookupName: eth7": {
			ioType:             IoNetEth,
			lookupName:         "eth7",
			expectedBundleName: "eth7",
		},
		// Test Ignore case
		"ioType: IoNetEth, lookupName: ETH7": {
			ioType:             IoNetEth,
			lookupName:         "ETH7",
			expectedBundleName: "eth7",
		},
	}

	// Basic test
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		ioBundle := aa.LookupIoBundlePhylabel(test.lookupName)
		if ioBundle == nil {
			assert.Equal(t, test.expectedBundleName, "")
		} else {
			assert.Equal(t, test.expectedBundleName, ioBundle.Phylabel)
		}
	}
}

func TestIoBundleFromPhyAdapter(t *testing.T) {
	phyAdapter := PhysicalIOAdapter{
		Ptype:        zcommon.PhyIoType_PhyIoNetEth,
		Phylabel:     "ethernet0",
		Logicallabel: "shopfloor",
		Assigngrp:    "eth-grp-1",
		Phyaddr: PhysicalAddress{
			Ifname:  "eth0",
			PciLong: "0000:f4:00.0",
			Irq:     "5",
			Ioports: "3f8-3ff",
			Serial:  "/dev/ttyS0",
		},
		Usage: zcommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
		UsagePolicy: PhyIOUsagePolicy{
			FreeUplink: true,
		},
	}
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ibPtr := IoBundleFromPhyAdapter(log, phyAdapter)
	assert.NotEqual(t, ibPtr, nil)
	assert.Equal(t, IoType(phyAdapter.Ptype), ibPtr.Type)
	assert.Equal(t, phyAdapter.Phylabel, ibPtr.Phylabel)
	assert.Equal(t, phyAdapter.Logicallabel, ibPtr.Logicallabel)
	assert.Equal(t, phyAdapter.Assigngrp, ibPtr.AssignmentGroup)
	assert.Equal(t, phyAdapter.Phyaddr.Ifname, ibPtr.Ifname)
	assert.Equal(t, phyAdapter.Phyaddr.PciLong, ibPtr.PciLong)
	assert.Equal(t, phyAdapter.Phyaddr.Irq, ibPtr.Irq)
	assert.Equal(t, phyAdapter.Phyaddr.Ioports, ibPtr.Ioports)
	assert.Equal(t, phyAdapter.Phyaddr.Serial, ibPtr.Serial)
	assert.Equal(t, phyAdapter.Usage, ibPtr.Usage)
}

// IoBundleFromPhyAdapter — IsNet with empty Ifname (fallback to logicallabel or phylabel)

func TestIoBundleFromPhyAdapterEmptyIfname(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)

	// IsNet, no ifname, logicallabel set → use logicallabel
	pa1 := PhysicalIOAdapter{
		Ptype:        zcommon.PhyIoType_PhyIoNetEth,
		Phylabel:     "eth0",
		Logicallabel: "mgmt",
		Phyaddr:      PhysicalAddress{Ifname: ""}, // empty
	}
	ib1 := IoBundleFromPhyAdapter(log, pa1)
	assert.Equal(t, "mgmt", ib1.Ifname)

	// IsNet, no ifname, no logicallabel → use phylabel
	pa2 := PhysicalIOAdapter{
		Ptype:        zcommon.PhyIoType_PhyIoNetEth,
		Phylabel:     "eth0",
		Logicallabel: "",
		Phyaddr:      PhysicalAddress{Ifname: ""}, // empty
	}
	ib2 := IoBundleFromPhyAdapter(log, pa2)
	assert.Equal(t, "eth0", ib2.Ifname)
}

var aa2 = AssignableAdapters{
	Initialized: true,
	IoBundleList: []IoBundle{
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth0-1",
			Phylabel:        "eth0",
			Ifname:          "eth0",
			PciLong:         "0000:f2:00.0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth0-1",
			Phylabel:        "eth1",
			Ifname:          "eth1",
			PciLong:         "0000:f2:00.0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth2",
			Phylabel:        "eth2",
			Ifname:          "eth2",
			PciLong:         "0000:f2:00.0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth3",
			Phylabel:        "eth3",
			Ifname:          "eth3",
			PciLong:         "0000:f2:00.1",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth4",
			Ifname:          "eth4",
			PciLong:         "0000:f4:00.0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth5",
			Ifname:          "eth5",
			PciLong:         "0000:f4:00.1",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth6",
			Ifname:          "eth6",
			PciLong:         "0000:f4:00.2",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth4-7",
			Phylabel:        "eth7",
			Ifname:          "eth7",
			PciLong:         "0000:f4:00.3",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth8",
			Phylabel:        "eth8",
			Ifname:          "eth8",
			PciLong:         "0000:f8:00.0",
		},
		{
			Type:            IoNetEth,
			AssignmentGroup: "eth9",
			Phylabel:        "eth9",
			Ifname:          "eth9",
			PciLong:         "0000:f8:00.1",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB0",
			Logicallabel:    "USB0",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB1",
			Logicallabel:    "USB1",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB2",
			Logicallabel:    "USB2",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB3",
			Logicallabel:    "USB3",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB4",
			Logicallabel:    "USB4",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB5",
			Logicallabel:    "USB5",
			AssignmentGroup: "USB-A",
			Ifname:          "",
			PciLong:         "0000:f0:15.0",
		},
		{
			Type:            IoUSBController,
			Phylabel:        "USB-C",
			Logicallabel:    "USB6",
			AssignmentGroup: "USB-C",
			Ifname:          "",
			PciLong:         "0000:f5:00.0",
		},
		{
			Type:            IoCom,
			Phylabel:        "COM1",
			Logicallabel:    "COM1",
			AssignmentGroup: "COM1",
			Ifname:          "",
			PciLong:         "",
			Serial:          "/dev/ttyS0",
		},
		{
			Type:            IoCom,
			Phylabel:        "COM2",
			Logicallabel:    "COM2",
			AssignmentGroup: "COM2",
			Ifname:          "",
			PciLong:         "",
			Serial:          "/dev/ttyS1",
		},
		{
			Type:            IoCom,
			Phylabel:        "COM3",
			Logicallabel:    "COM3",
			AssignmentGroup: "COM34",
			Ifname:          "",
			PciLong:         "",
			Serial:          "/dev/ttyS2",
		},
		{
			Type:            IoCom,
			Phylabel:        "COM4",
			Logicallabel:    "COM4",
			AssignmentGroup: "COM34",
			Ifname:          "",
			PciLong:         "",
			Serial:          "/dev/ttyS3",
		},
		{
			Type:            IoAudio,
			Phylabel:        "Audio",
			Logicallabel:    "Audio",
			AssignmentGroup: "",
			Ifname:          "None",
			PciLong:         "0000:f5:01.f",
		},
	},
}

// Same indices as above
var aa2Errors = []string{
	"CheckBadAssignmentGroup: eth2 same PCI controller as eth0; pci long 0000:f2:00.0 vs 0000:f2:00.0; CheckBadAssignmentGroup: eth3 same PCI controller as eth0; pci long 0000:f2:00.1 vs 0000:f2:00.0",
	"CheckBadAssignmentGroup: eth2 same PCI controller as eth1; pci long 0000:f2:00.0 vs 0000:f2:00.0; CheckBadAssignmentGroup: eth3 same PCI controller as eth1; pci long 0000:f2:00.1 vs 0000:f2:00.0",
	"CheckBadAssignmentGroup: eth0 same PCI controller as eth2; pci long 0000:f2:00.0 vs 0000:f2:00.0; CheckBadAssignmentGroup: eth1 same PCI controller as eth2; pci long 0000:f2:00.0 vs 0000:f2:00.0; CheckBadAssignmentGroup: eth3 same PCI controller as eth2; pci long 0000:f2:00.1 vs 0000:f2:00.0",
	"CheckBadAssignmentGroup: eth0 same PCI controller as eth3; pci long 0000:f2:00.0 vs 0000:f2:00.1; CheckBadAssignmentGroup: eth1 same PCI controller as eth3; pci long 0000:f2:00.0 vs 0000:f2:00.1; CheckBadAssignmentGroup: eth2 same PCI controller as eth3; pci long 0000:f2:00.0 vs 0000:f2:00.1",
	"",
	"",
	"",
	"",
	"CheckBadAssignmentGroup: eth9 same PCI controller as eth8; pci long 0000:f8:00.1 vs 0000:f8:00.0",
	"CheckBadAssignmentGroup: eth8 same PCI controller as eth9; pci long 0000:f8:00.0 vs 0000:f8:00.1",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
	"",
}

func TestCheckBadAssignmentGroups(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	changed := aa2.CheckBadAssignmentGroups(log, PCISameController)
	assert.True(t, changed)
	assert.Equal(t, len(aa2.IoBundleList), len(aa2Errors))
	for i, ib := range aa2.IoBundleList {
		t.Logf("Running test case TestCheckBadAssignmentGroups[%d]", i)
		assert.Equal(t, aa2Errors[i], ib.Error.String())
	}
}

// CheckBadAssignmentGroups — UsbAddr and UsbProduct continue branches

func TestCheckBadAssignmentGroupsUSBSkip(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)

	// Two bundles on the same PCI controller, but one has UsbAddr → skip
	aa := AssignableAdapters{
		Initialized: true,
		IoBundleList: []IoBundle{
			{
				Phylabel:        "eth0",
				AssignmentGroup: "grp1",
				PciLong:         "0000:01:00.0",
				UsbAddr:         "1:1",
			},
			{
				Phylabel:        "eth1",
				AssignmentGroup: "grp2",
				PciLong:         "0000:01:00.0",
			},
		},
	}
	changed := aa.CheckBadAssignmentGroups(log, func(a, b string) bool { return a == b })
	// Should not flag collision because UsbAddr is non-empty
	assert.False(t, changed)

	// Now use UsbProduct instead
	aa2 := AssignableAdapters{
		Initialized: true,
		IoBundleList: []IoBundle{
			{
				Phylabel:        "eth0",
				AssignmentGroup: "grp1",
				PciLong:         "0000:01:00.0",
				UsbProduct:      "1234:5678",
			},
			{
				Phylabel:        "eth1",
				AssignmentGroup: "grp2",
				PciLong:         "0000:01:00.0",
			},
		},
	}
	changed = aa2.CheckBadAssignmentGroups(log, func(a, b string) bool { return a == b })
	assert.False(t, changed)
}

type expandControllersTestEntry struct {
	assignmentGroup string
	preLen          int
	postLen         int
	postMembers     []string
}

func TestExpandControllers(t *testing.T) {
	var testMatrix = map[string]expandControllersTestEntry{
		"eth0-3": {
			assignmentGroup: "eth0-1",
			preLen:          2,
			postLen:         4,
			postMembers:     []string{"eth0", "eth1", "eth2", "eth3"},
		},
		"eth0-3 from eth2": {
			assignmentGroup: "eth2",
			preLen:          1,
			postLen:         4,
			postMembers:     []string{"eth0", "eth1", "eth2", "eth3"},
		},
		"eth8-9 from eth8": {
			assignmentGroup: "eth8",
			preLen:          1,
			postLen:         2,
			postMembers:     []string{"eth8", "eth9"},
		},
		"com1": {
			assignmentGroup: "COM1",
			preLen:          1,
			postLen:         1,
			postMembers:     []string{"COM1"},
		},
		"com34": {
			assignmentGroup: "COM34",
			preLen:          2,
			postLen:         2,
			postMembers:     []string{"COM3", "COM4"},
		},
		"USB-A": {
			assignmentGroup: "USB-A",
			preLen:          6,
			postLen:         6,
			postMembers:     []string{"USB0", "USB1", "USB2", "USB3", "USB4", "USB5"},
		},
		"USB-C": {
			assignmentGroup: "USB-C",
			preLen:          1,
			postLen:         1,
			postMembers:     []string{"USB-C"},
		},
	}

	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	for testname, test := range testMatrix {
		t.Logf("TESTCASE: %s - Running", testname)
		preList := aa2.LookupIoBundleGroup(test.assignmentGroup)
		preLen := len(preList)
		postList := aa2.ExpandControllers(log, preList, PCISameController)
		postLen := len(postList)
		assert.Equal(t, test.preLen, preLen)
		assert.Equal(t, test.postLen, postLen)
		for _, m := range test.postMembers {
			found := false
			for _, ib := range postList {
				if ib.Phylabel == m {
					found = true
				}
			}
			assert.True(t, found, fmt.Sprintf("Expected %s in postList", m))
		}
	}
}

// TestIOBundleErrorWarning covers the advisory-warning path used to report
// device-model inconsistencies EVE works around: IsOnlyWarnings distinguishes a
// warnings-only bundle from one that also carries a hard error.
func TestIOBundleErrorWarning(t *testing.T) {
	var e IOBundleError
	assert.False(t, e.IsOnlyWarnings(), "empty error should not be only-warnings")

	e.AppendWarning(errors.New("model ifname does not match kernel; matched by PCI"))
	assert.False(t, e.Empty())
	assert.True(t, e.IsOnlyWarnings(), "a lone warning should be only-warnings")
	assert.True(t, strings.Contains(e.String(), "matched by PCI"))

	e.Append(errors.New("hard error"))
	assert.False(t, e.IsOnlyWarnings(), "a hard error must downgrade from only-warnings")
}

// TestAppendEntryDedup covers the duplicate-suppression in the append path:
// re-adding an identical entry does not grow the list, but entries differing in
// text, warning flag, or group scope are kept distinct.
func TestAppendEntryDedup(t *testing.T) {
	var e IOBundleError
	e.Append(errors.New("same"))
	e.Append(errors.New("same"))
	assert.Equal(t, 1, len(e.Errors), "identical hard errors should dedup")

	e.AppendWarning(errors.New("same"))
	assert.Equal(t, 2, len(e.Errors), "warning differs from hard error of same text")

	e.AppendGroupError(errors.New("same"))
	assert.Equal(t, 3, len(e.Errors), "group-scoped differs from member-scoped")

	e.AppendGroupError(errors.New("same"))
	assert.Equal(t, 3, len(e.Errors), "identical group-scoped errors should dedup")
}

// TestRemoveByTypePreservesWarning verifies that clearing a specific error type
// leaves advisory warnings (and other error types) in place.
func TestRemoveByTypePreservesWarning(t *testing.T) {
	var e IOBundleError
	e.AppendWarning(errors.New("renamed to match model"))
	e.Append(ErrIoBundleMissingDevice{msg: "PCI device does not exist"})
	assert.Equal(t, 2, len(e.Errors))

	e.RemoveByType(ErrIoBundleMissingDevice{})
	assert.Equal(t, 1, len(e.Errors), "only the missing-device error should be removed")
	assert.True(t, e.IsOnlyWarnings(), "the surviving entry is the warning")
	assert.Contains(t, e.String(), "renamed to match model")
}

// TestAggregateIoBundleGroupErrors covers the reporting aggregation: group-scoped
// entries reported once without attribution, member-scoped entries attributed to
// their member, and severity derived from whether every entry is a warning.
func TestAggregateIoBundleGroupErrors(t *testing.T) {
	// Empty group.
	agg := AggregateIoBundleGroupErrors(nil)
	assert.True(t, agg.Empty)
	assert.False(t, agg.OnlyWarnings)

	// A group-scoped collision stored (identically) on both members must be
	// reported once, unattributed; a member-scoped warning on one member must be
	// attributed to that member.
	m1 := &IoBundle{Logicallabel: "eth0"}
	m2 := &IoBundle{Logicallabel: "eth1"}
	m1.Error.AppendGroupError(errors.New("pci collision among group members"))
	m2.Error.AppendGroupError(errors.New("pci collision among group members"))
	m1.Error.AppendWarning(errors.New("renamed to match model"))

	agg = AggregateIoBundleGroupErrors([]*IoBundle{m1, m2})
	assert.False(t, agg.Empty)
	// The collision is a hard (group-scoped) error, so severity is error.
	assert.False(t, agg.OnlyWarnings)
	assert.Equal(t, 1, strings.Count(agg.Description, "pci collision among group members"),
		"group-scoped entry reported exactly once")
	assert.Contains(t, agg.Description, "eth0: renamed to match model",
		"member-scoped entry attributed to its member")

	// Warnings-only group -> OnlyWarnings true.
	w1 := &IoBundle{Logicallabel: "eth0"}
	w1.Error.AppendWarning(errors.New("matched by PCI"))
	aggW := AggregateIoBundleGroupErrors([]*IoBundle{w1})
	assert.True(t, aggW.OnlyWarnings)
	assert.Contains(t, aggW.Description, "eth0: matched by PCI")
}

// TestSetSourceErrors covers the reconcile semantics a source uses to refresh
// its own entries each pass: add/keep/remove, a stable timestamp while the set
// is unchanged (or only shrinks), a bump on add, reset when emptied, and no
// effect on other sources' entries.
func TestSetSourceErrors(t *testing.T) {
	var e IOBundleError
	owner := ErrIoBundleModelInconsistency{}

	// Initial add.
	assert.True(t, e.SetSourceErrors(owner, true, false, []string{"a", "b"}))
	assert.Equal(t, 2, len(e.Errors))
	t0 := e.TimeOfError
	assert.False(t, t0.IsZero())

	// Re-set with the same desired set: no change, timestamp untouched.
	assert.False(t, e.SetSourceErrors(owner, true, false, []string{"a", "b"}))
	assert.Equal(t, t0, e.TimeOfError, "unchanged set must not move the timestamp")

	// Remove one (no add): changed, but timestamp not bumped.
	assert.True(t, e.SetSourceErrors(owner, true, false, []string{"a"}))
	assert.Equal(t, 1, len(e.Errors))
	assert.Equal(t, t0, e.TimeOfError, "removal-only must not bump the timestamp")

	// A different source's entry is untouched by this source's reconcile.
	e.Append(ErrOwnParent{})
	assert.True(t, e.HasErrorByType(ErrOwnParent{}))
	e.SetSourceErrors(owner, true, false, nil) // clear this source
	assert.False(t, e.HasErrorByType(owner), "own entries cleared")
	assert.True(t, e.HasErrorByType(ErrOwnParent{}), "other source preserved")
	assert.False(t, e.TimeOfError.IsZero(), "still has the other source's error")
}

func TestHardErrorString(t *testing.T) {
	t.Parallel()

	var e IOBundleError
	assert.Equal(t, "", e.HardErrorString(), "no entries")

	e.SetSourceErrors(ErrIoBundleRename{}, true, false, []string{"renamed"})
	assert.False(t, e.Empty(), "the warning is recorded")
	assert.Equal(t, "", e.HardErrorString(), "a warning is not a hard error")

	e.SetSourceErrors(ErrIoBundleMissingDevice{}, false, false, []string{"missing"})
	assert.Equal(t, "missing", e.HardErrorString(), "only the hard error is returned")

	e.SetSourceErrors(ErrIoBundleMissingDevice{}, false, false, nil)
	assert.Equal(t, "", e.HardErrorString(), "hard error cleared, warning remains")
	assert.False(t, e.Empty())
}

func alternativeCheckBadUSBBundlesImpl(bundles []IoBundle) {
	for i := range bundles {
		if bundles[i].UsbAddr == "" && bundles[i].UsbProduct == "" {
			continue
		}
		for j := range bundles {
			errStr := ""
			if i == j {
				continue
			}
			if bundles[j].UsbAddr == "" && bundles[j].UsbProduct == "" {
				continue
			}

			if bundles[i].UsbAddr != "" || bundles[j].UsbAddr != "" {
				if bundles[i].UsbAddr != bundles[j].UsbAddr {
					continue
				} else {
					errStr = "usbaddr same"
				}
			}

			if bundles[i].UsbProduct != "" || bundles[j].UsbProduct != "" {
				if bundles[i].UsbProduct != bundles[j].UsbProduct {
					continue
				} else {
					errStr = fmt.Sprintf("%s usbproduct same", errStr)
				}
			}

			if bundles[i].PciLong != "" || bundles[j].PciLong != "" {
				if bundles[i].PciLong != bundles[j].PciLong {
					continue
				} else {
					errStr = fmt.Sprintf("%s pci address same", errStr)
				}
			}

			if errStr != "" {
				bundles[i].Error.Append(errors.New(errStr))
				bundles[j].Error.Append(errors.New(errStr))
			}
		}
	}
}

func TestClearingCycleErrors(t *testing.T) {
	t.Parallel()

	aa := AssignableAdapters{}
	bundles := make([]IoBundle, 2)

	bundles[0].Phylabel = "usb1"
	bundles[1].Phylabel = "usb2"

	bundles[0].UsbAddr = "1:1"
	bundles[1].UsbAddr = "1:2"

	bundles[0].AssignmentGroup = "a1"
	bundles[1].AssignmentGroup = "a2"

	bundles[0].ParentAssignmentGroup = "a2"
	bundles[1].ParentAssignmentGroup = "a1"

	aa.IoBundleList = bundles

	aa.CheckParentAssigngrp()

	errFound := func() bool {
		found := false
		for _, ioBundle := range aa.IoBundleList {
			if ioBundle.Error.String() != "" {
				found = true
			}
		}
		return found
	}

	if !errFound() {
		t.Fatalf("no error found although there is a cycle: %+v", aa.IoBundleList)
	}

	aa.IoBundleList[1].ParentAssignmentGroup = "p2"
	aa.CheckParentAssigngrp()
	if errFound() {
		t.Fatalf("error found although there is no cycle anymore: %+v", aa.IoBundleList)
	}
}

func TestClearingUSBCollision(t *testing.T) {
	t.Parallel()
	aa := AssignableAdapters{}
	bundles := make([]IoBundle, 2)

	bundles[0].Phylabel = "usb1"
	bundles[1].Phylabel = "usb2"

	bundles[0].UsbAddr = "1:1"
	bundles[1].UsbAddr = bundles[0].UsbAddr
	aa.IoBundleList = bundles

	aa.CheckBadUSBBundles()

	for _, ioBundle := range aa.IoBundleList {
		t.Logf("%s / %s", ioBundle.Phylabel, ioBundle.Error.String())
		if ioBundle.Error.String() == "" {
			t.Fatalf("expected collision for ioBundle %s", ioBundle.Phylabel)
		}
	}

	// Break the collision; CheckBadUSBBundles must clear the stale collision
	// error on its own (reconcile), without a manual clear.
	aa.IoBundleList[0].UsbAddr = "1:2"

	aa.CheckBadUSBBundles()
	for _, ioBundle := range aa.IoBundleList {
		t.Logf("%s / %s", ioBundle.Phylabel, ioBundle.Error.String())
		if ioBundle.Error.String() != "" {
			t.Fatalf("expected no collision for ioBundle %s", ioBundle.Phylabel)
		}
	}
}

func FuzzCheckBadUSBBundles(f *testing.F) {
	f.Fuzz(func(t *testing.T,
		// ioBundle 1
		pciLong1 string,
		usbAddr1 string,
		usbProduct1 string,
		// ioBundle 2
		pciLong2 string,
		usbAddr2 string,
		usbProduct2 string,
		// ioBundle 3
		pciLong3 string,
		usbAddr3 string,
		usbProduct3 string,
	) {
		alternativeCheckBundles := make([]IoBundle, 3)

		alternativeCheckBundles[0].PciLong = pciLong1
		alternativeCheckBundles[0].UsbAddr = usbAddr1
		alternativeCheckBundles[0].UsbProduct = usbProduct1

		alternativeCheckBundles[1].PciLong = pciLong2
		alternativeCheckBundles[1].UsbAddr = usbAddr2
		alternativeCheckBundles[1].UsbProduct = usbProduct2

		alternativeCheckBundles[2].PciLong = pciLong3
		alternativeCheckBundles[2].UsbAddr = usbAddr3
		alternativeCheckBundles[2].UsbProduct = usbProduct3

		alternativeCheckBadUSBBundlesImpl(alternativeCheckBundles)

		aa := AssignableAdapters{}
		bundles := make([]IoBundle, 3)
		bundles[0].PciLong = pciLong1
		bundles[0].UsbAddr = usbAddr1
		bundles[0].UsbProduct = usbProduct1

		bundles[1].PciLong = pciLong2
		bundles[1].UsbAddr = usbAddr2
		bundles[1].UsbProduct = usbProduct2

		bundles[2].PciLong = pciLong3
		bundles[2].UsbAddr = usbAddr3
		bundles[2].UsbProduct = usbProduct3

		aa.IoBundleList = bundles

		aa.CheckBadUSBBundles()

		failed := false
		for i := 0; i < len(bundles); i++ {
			if bundles[i].Error.String() != "" && alternativeCheckBundles[i].Error.String() != "" {
				continue
			}
			if bundles[i].Error.String() == "" && alternativeCheckBundles[i].Error.String() == "" {
				continue
			}

			failed = true
		}

		if failed {
			for i := 0; i < len(bundles); i++ {
				t.Logf("'%s' '%s' '%s' : '%s' <-> '%s'", bundles[i].PciLong, bundles[i].UsbAddr, bundles[i].UsbProduct,
					bundles[i].Error.String(), alternativeCheckBundles[i].Error.String())
			}
			t.Fatal("fail - check log")
		}
	})
}

func TestCheckBadParentAssigngrp(t *testing.T) {
	t.Parallel()
	aa := AssignableAdapters{}

	aa.IoBundleList = []IoBundle{
		{
			Phylabel:              "1",
			AssignmentGroup:       "BBB",
			ParentAssignmentGroup: "AAA",
		},
		{
			Phylabel:              "2",
			AssignmentGroup:       "BBB",
			ParentAssignmentGroup: "ZZZ",
		},
	}

	aa.CheckParentAssigngrp()

	errorSet := false
	for _, ioBundle := range aa.IoBundleList {
		if ioBundle.Error.String() == "IOBundle with parentassigngrp mismatch found" {
			errorSet = true
			break
		}
	}

	if !errorSet {
		t.Fatal("wrong error message")
	}
}

func TestCheckBadParentAssigngrpLoop(t *testing.T) {
	t.Parallel()
	aa := AssignableAdapters{}

	aa.IoBundleList = []IoBundle{
		{
			Phylabel:              "1",
			AssignmentGroup:       "BBB",
			ParentAssignmentGroup: "AAA",
		},
		{
			Phylabel:              "2",
			AssignmentGroup:       "AAA",
			ParentAssignmentGroup: "AAA",
		},
	}

	aa.CheckParentAssigngrp()

	for _, ioBundle := range aa.IoBundleList {
		if ioBundle.Phylabel == "2" {
			if ioBundle.Error.String() != "IOBundle cannot be it's own parent" {
				t.Fatal("wrong error message")
			}
		}
	}

	aa.IoBundleList = []IoBundle{
		{
			Phylabel:              "1",
			AssignmentGroup:       "BBB",
			ParentAssignmentGroup: "AAA",
		},
		{
			Phylabel:              "2",
			AssignmentGroup:       "AAA",
			ParentAssignmentGroup: "BBB",
		},
	}

	aa.CheckParentAssigngrp()

	errorSet := false
	for _, ioBundle := range aa.IoBundleList {
		if ioBundle.Error.String() == "Cycle detected, please check provided parentassigngrp/assigngrp" {
			errorSet = true
			break
		}

	}
	if !errorSet {
		t.Fatal("wrong error message")
	}

}

// CheckParentAssigngrp — ErrEmptyAssigngrpWithParent branch

func TestCheckParentAssigngrpEmptyAssigngrp(t *testing.T) {
	aa := AssignableAdapters{
		IoBundleList: []IoBundle{
			{
				Phylabel:              "1",
				AssignmentGroup:       "", // empty
				ParentAssignmentGroup: "AAA",
			},
		},
	}
	result := aa.CheckParentAssigngrp()
	assert.True(t, result)

	found := false
	for _, ib := range aa.IoBundleList {
		if ib.Phylabel == "1" {
			found = ib.Error.String() != ""
		}
	}
	assert.True(t, found, "expected error on bundle with empty assigngrp but non-empty parent")
}

func TestCheckBadUSBBundles(t *testing.T) {
	t.Parallel()
	aa := AssignableAdapters{}

	type bundleWithError struct {
		bundle        IoBundle
		expectedError string
	}
	bundleTestCases := []struct {
		bundleWithError []bundleWithError
	}{
		{
			bundleWithError: []bundleWithError{
				{
					bundle:        IoBundle{Phylabel: "1", UsbAddr: "1:1", UsbProduct: "a:a", PciLong: "1:1"},
					expectedError: "ioBundle collision: 1 (usbaddr 1:1, usbproduct a:a, pcilong 1:1); 2 (usbaddr 1:1, usbproduct a:a, pcilong 1:1)",
				},
				{
					bundle:        IoBundle{Phylabel: "2", UsbAddr: "1:1", UsbProduct: "a:a", PciLong: "1:1"},
					expectedError: "ioBundle collision: 1 (usbaddr 1:1, usbproduct a:a, pcilong 1:1); 2 (usbaddr 1:1, usbproduct a:a, pcilong 1:1)",
				},
			},
		},
		{
			bundleWithError: []bundleWithError{
				{
					bundle:        IoBundle{Phylabel: "3", UsbAddr: "1:1", UsbProduct: "a:a"},
					expectedError: "ioBundle collision: 3 (usbaddr 1:1, usbproduct a:a); 4 (usbaddr 1:1, usbproduct a:a)",
				},
				{
					bundle:        IoBundle{Phylabel: "4", UsbAddr: "1:1", UsbProduct: "a:a"},
					expectedError: "ioBundle collision: 3 (usbaddr 1:1, usbproduct a:a); 4 (usbaddr 1:1, usbproduct a:a)",
				},
				{
					bundle:        IoBundle{Phylabel: "5", UsbAddr: "1:1", UsbProduct: ""},
					expectedError: "",
				},
			},
		},
		{
			bundleWithError: []bundleWithError{
				{
					bundle:        IoBundle{Phylabel: "6", UsbAddr: "1:1", UsbProduct: ""},
					expectedError: "ioBundle collision: 6 (usbaddr 1:1); 7 (usbaddr 1:1)",
				},
				{
					bundle:        IoBundle{Phylabel: "7", UsbAddr: "1:1", UsbProduct: ""},
					expectedError: "ioBundle collision: 6 (usbaddr 1:1); 7 (usbaddr 1:1)",
				},
			},
		},
		{
			bundleWithError: []bundleWithError{
				{
					bundle:        IoBundle{Phylabel: "8", UsbAddr: "", UsbProduct: "a:a"},
					expectedError: "ioBundle collision: 8 (usbproduct a:a); 9 (usbproduct a:a)",
				},
				{
					bundle:        IoBundle{Phylabel: "9", UsbAddr: "", UsbProduct: "a:a"},
					expectedError: "ioBundle collision: 8 (usbproduct a:a); 9 (usbproduct a:a)",
				},
			},
		},
		{
			bundleWithError: []bundleWithError{
				{
					bundle: IoBundle{Phylabel: "10", UsbAddr: "", UsbProduct: ""},
				},
				{
					bundle: IoBundle{Phylabel: "11", UsbAddr: "", UsbProduct: ""},
				},
			},
		},
		{
			// Receptacles of one USB controller, which a model may list
			// individually and put in a single assignment group. They share a
			// PCI address but identify no USB device, so they do not collide.
			bundleWithError: []bundleWithError{
				{bundle: IoBundle{Phylabel: "USB0", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
				{bundle: IoBundle{Phylabel: "USB1", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
				{bundle: IoBundle{Phylabel: "USB2", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
				{bundle: IoBundle{Phylabel: "USB3", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
				{bundle: IoBundle{Phylabel: "USB4", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
				{bundle: IoBundle{Phylabel: "USB5", Type: IoUSB, PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"}},
			},
		},
		{
			// Grouping does not exempt bundles that do name the same USB device.
			bundleWithError: []bundleWithError{
				{
					bundle:        IoBundle{Phylabel: "12", UsbAddr: "1:2", PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"},
					expectedError: "ioBundle collision: 12 (usbaddr 1:2, pcilong 0000:00:15.0, assigngrp USB-A); 13 (usbaddr 1:2, pcilong 0000:00:15.0, assigngrp USB-A)",
				},
				{
					bundle:        IoBundle{Phylabel: "13", UsbAddr: "1:2", PciLong: "0000:00:15.0", AssignmentGroup: "USB-A"},
					expectedError: "ioBundle collision: 12 (usbaddr 1:2, pcilong 0000:00:15.0, assigngrp USB-A); 13 (usbaddr 1:2, pcilong 0000:00:15.0, assigngrp USB-A)",
				},
			},
		},
	}

	for _, testCase := range bundleTestCases {
		bundles := make([]IoBundle, 0)

		for _, bundle := range testCase.bundleWithError {
			bundles = append(bundles, bundle.bundle)
		}
		aa.IoBundleList = bundles

		aa.CheckBadUSBBundles()

		for i, bundleWithErr := range testCase.bundleWithError {
			if bundles[i].Error.String() != bundleWithErr.expectedError {
				t.Fatalf("bundle %s expected error \n'%s', got error \n'%s'",
					bundleWithErr.bundle.Phylabel, bundleWithErr.expectedError, bundles[i].Error.String())
			}
		}
	}
}

type (
	testErr1 struct{}
	testErr2 struct{}
	testErr3 struct {
		error
	}
	testErr4 struct {
		error
	}
)

func (testErr1) Error() string {
	return "err1"
}

func (testErr2) Error() string {
	return "err2"
}

func TestIoBundleError(t *testing.T) {
	iobe := IOBundleError{}

	iobe.Append(testErr1{})

	if !iobe.HasErrorByType(testErr1{}) {
		t.Fatal("has not error testErr1")
	}
	if iobe.HasErrorByType(testErr2{}) {
		t.Fatal("has error testErr2, but shouldn't")
	}

	if iobe.String() != "err1" {
		t.Fatalf("expected error string to be 'err1', but got '%s'", iobe.String())
	}

	iobe.Append(testErr2{})

	if iobe.String() != "err1; err2" {
		t.Fatalf("expected error string to be 'err1; err2', but got '%s'", iobe.String())
	}

	iobe.Append(testErr1{})

	iobe.removeByType(testErr1{})

	if iobe.String() != "err2" {
		t.Fatalf("expected error string to be 'err2', but got '%s'", iobe.String())
	}
	if !iobe.HasErrorByType(testErr2{}) {
		t.Fatal("has not error testErr2")
	}

	err3 := testErr3{fmt.Errorf("err3")}
	err4 := testErr4{fmt.Errorf("err4")}
	iobe.Append(err3)
	iobe.Append(err4)

	if iobe.String() != "err2; err3; err4" {
		t.Fatalf("expected error string to be 'err2; err3; err4', but got '%s'", iobe.String())
	}

	iobe.removeByType(testErr3{})
	if iobe.String() != "err2; err4" {
		t.Fatalf("expected error string to be 'err2; err4', but got '%s'", iobe.String())
	}
}

func TestIoBundleCmpable(t *testing.T) {
	io1 := IoBundle{}
	io2 := IoBundle{}

	cmp.Diff(io1, io2)
}

// IoBundle.IsUSBController

func TestIoBundleIsUSBController(t *testing.T) {
	// Type is IoUSBController → true
	ib := IoBundle{Type: IoUSBController}
	assert.True(t, ib.IsUSBController())

	// Type is IoUSB with no addr/product → treated as controller
	ib = IoBundle{Type: IoUSB, UsbAddr: "", UsbProduct: ""}
	assert.True(t, ib.IsUSBController())

	// Type is IoUSB with UsbAddr set → not a controller
	ib = IoBundle{Type: IoUSB, UsbAddr: "1:2", UsbProduct: ""}
	assert.False(t, ib.IsUSBController())

	// Type is IoUSB with UsbProduct set → not a controller
	ib = IoBundle{Type: IoUSB, UsbAddr: "", UsbProduct: "0951:1666"}
	assert.False(t, ib.IsUSBController())

	// Other type → false
	ib = IoBundle{Type: IoNetEth}
	assert.False(t, ib.IsUSBController())
}

// AssignableAdapters.LookupIoBundleLogicallabel

func TestLookupIoBundleLogicallabel(t *testing.T) {
	testAA := AssignableAdapters{
		IoBundleList: []IoBundle{
			{Logicallabel: "shopfloor", Phylabel: "eth0"},
			{Logicallabel: "office", Phylabel: "eth1"},
		},
	}
	ib := testAA.LookupIoBundleLogicallabel("SHOPFLOOR")
	require.NotNil(t, ib)
	assert.Equal(t, "eth0", ib.Phylabel)

	assert.Nil(t, testAA.LookupIoBundleLogicallabel("missing"))
}

// AssignableAdapters.LookupIoBundleIfName

func TestLookupIoBundleIfName(t *testing.T) {
	testAA := AssignableAdapters{
		IoBundleList: []IoBundle{
			{Type: IoNetEth, Ifname: "eth0"},
			{Type: IoNetEth, Ifname: "eth1"},
			{Type: IoUSBController, Ifname: "usb0"}, // not IoNet*
		},
	}
	ib := testAA.LookupIoBundleIfName("ETH0")
	require.NotNil(t, ib)
	assert.Equal(t, "eth0", ib.Ifname)

	assert.Nil(t, testAA.LookupIoBundleIfName("usb0"))
	assert.Nil(t, testAA.LookupIoBundleIfName("missing"))
}

// AssignableAdapters.LookupIoBundleAny

func TestLookupIoBundleAny(t *testing.T) {
	testAA := AssignableAdapters{
		IoBundleList: []IoBundle{
			{Type: IoNetEth, Phylabel: "eth0", Logicallabel: "office", AssignmentGroup: "eth-grp"},
			{Type: IoNetEth, Phylabel: "eth1", Logicallabel: "shopfloor", AssignmentGroup: "eth-grp"},
		},
	}

	// Match by group → returns both
	list := testAA.LookupIoBundleAny("eth-grp")
	assert.Len(t, list, 2)

	// Match by phylabel (part of group) → returns group
	list = testAA.LookupIoBundleAny("eth0")
	assert.Len(t, list, 2)

	// Match by logicallabel → returns group
	list = testAA.LookupIoBundleAny("office")
	assert.Len(t, list, 2)

	// No match
	list = testAA.LookupIoBundleAny("missing")
	assert.Len(t, list, 0)
}

// LookupIoBundleAny — singleton (empty AssignmentGroup)

func TestLookupIoBundleAnySingleton(t *testing.T) {
	testAA := AssignableAdapters{
		IoBundleList: []IoBundle{
			// Singleton: no AssignmentGroup
			{Type: IoNetEth, Phylabel: "eth0", Logicallabel: "mgmt", AssignmentGroup: ""},
		},
	}

	// Found by phylabel, no group → singleton path
	list := testAA.LookupIoBundleAny("eth0")
	require.Len(t, list, 1)
	assert.Equal(t, "eth0", list[0].Phylabel)

	// Found by logicallabel, no group → singleton path
	list = testAA.LookupIoBundleAny("mgmt")
	require.Len(t, list, 1)
}

// LookupIoBundleGroup — empty group and bundle with no assignment group

func TestLookupIoBundleGroupEdgeCases(t *testing.T) {
	testAA := AssignableAdapters{
		IoBundleList: []IoBundle{
			// One bundle without an AssignmentGroup (should be skipped)
			{Type: IoNetEth, Phylabel: "eth0", AssignmentGroup: ""},
			// One bundle with an AssignmentGroup
			{Type: IoNetEth, Phylabel: "eth1", AssignmentGroup: "grp1"},
		},
	}

	// Empty group string → returns empty immediately
	list := testAA.LookupIoBundleGroup("")
	assert.Empty(t, list)

	// Non-empty group → skips bundle with empty AssignmentGroup
	list = testAA.LookupIoBundleGroup("grp1")
	require.Len(t, list, 1)
	assert.Equal(t, "eth1", list[0].Phylabel)
}

// HasAdapterChanged: returns false when identical, true when any field differs

func TestHasAdapterChangedUnchanged(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{
		Type:            IoNetEth,
		Phylabel:        "eth0",
		Logicallabel:    "shopfloor",
		AssignmentGroup: "eth-grp",
		Ifname:          "eth0",
		PciLong:         "0000:f4:00.0",
		Serial:          "/dev/ttyS0",
		UsbAddr:         "1:2",
		UsbProduct:      "0951:1666",
		Irq:             "5",
		Ioports:         "3f8-3ff",
		Usage:           zcommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	}
	phyAdapter := PhysicalIOAdapter{
		Ptype:        zcommon.PhyIoType_PhyIoNetEth,
		Phylabel:     ib.Phylabel,
		Logicallabel: ib.Logicallabel,
		Assigngrp:    ib.AssignmentGroup,
		Phyaddr: PhysicalAddress{
			Ifname:     ib.Ifname,
			PciLong:    ib.PciLong,
			Serial:     ib.Serial,
			UsbAddr:    ib.UsbAddr,
			UsbProduct: ib.UsbProduct,
			Irq:        ib.Irq,
			Ioports:    ib.Ioports,
		},
		Usage: ib.Usage,
	}
	assert.False(t, ib.HasAdapterChanged(log, phyAdapter))
}

func TestHasAdapterChangedType(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{Type: IoNetEth, Phylabel: "eth0"}
	phyAdapter := PhysicalIOAdapter{Ptype: zcommon.PhyIoType_PhyIoUSB, Phylabel: "eth0"}
	assert.True(t, ib.HasAdapterChanged(log, phyAdapter))
}

func TestHasAdapterChangedPhylabel(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{Type: IoNetEth, Phylabel: "eth0"}
	phyAdapter := PhysicalIOAdapter{Ptype: zcommon.PhyIoType_PhyIoNetEth, Phylabel: "eth1"}
	assert.True(t, ib.HasAdapterChanged(log, phyAdapter))
}

func TestHasAdapterChangedIfname(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{Type: IoNetEth, Phylabel: "eth0", Ifname: "eth0"}
	phyAdapter := PhysicalIOAdapter{
		Ptype:    zcommon.PhyIoType_PhyIoNetEth,
		Phylabel: "eth0",
		Phyaddr:  PhysicalAddress{Ifname: "eth1"},
	}
	assert.True(t, ib.HasAdapterChanged(log, phyAdapter))
}

func TestHasAdapterChangedLogicallabel(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{Type: IoNetEth, Phylabel: "eth0", Logicallabel: "old"}
	phyAdapter := PhysicalIOAdapter{
		Ptype:        zcommon.PhyIoType_PhyIoNetEth,
		Phylabel:     "eth0",
		Logicallabel: "new",
	}
	assert.True(t, ib.HasAdapterChanged(log, phyAdapter))
}

// AssignableAdapters.AddOrUpdateIoBundle

func TestAddOrUpdateIoBundle(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 0) //nolint:staticcheck
	aa := AssignableAdapters{Initialized: true}

	// Add new bundle
	ib := IoBundle{
		Type:     IoNetEth,
		Phylabel: "eth99",
		Ifname:   "eth99",
	}
	aa.AddOrUpdateIoBundle(log, ib)
	assert.Len(t, aa.IoBundleList, 1)
	assert.Equal(t, "eth99", aa.IoBundleList[0].Phylabel)

	// Update existing bundle - preserves IsPort
	existing := aa.LookupIoBundlePhylabel("eth99")
	require.NotNil(t, existing)
	existing.IsPort = true

	updated := ib
	updated.Ifname = "eth99-updated"
	aa.AddOrUpdateIoBundle(log, updated)
	assert.Len(t, aa.IoBundleList, 1)
	// IsPort preserved
	assert.True(t, aa.IoBundleList[0].IsPort)
}

// AddOrUpdateIoBundle — preserves all hardware-discovered fields

func TestAddOrUpdateIoBundlePreservesAllFields(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 0) //nolint:staticcheck
	aa2 := AssignableAdapters{Initialized: true}

	// Seed with a bundle that has all preserved fields set
	existing := IoBundle{
		Type:       IoNetEth,
		Phylabel:   "eth0",
		Ifname:     "eth0",
		IsPCIBack:  true,
		KeepInHost: true,
		PciLong:    "0000:01:00.0",
		Irq:        "16",
		Ioports:    "3f8-3ff",
		Serial:     "/dev/ttyS0",
		UsbAddr:    "1:2",
		UsbProduct: "0951:1666",
		Unique:     "unique-id",
		MacAddr:    "aa:bb:cc:dd:ee:ff",
		Cbattr:     map[string]string{"k": "v"},
	}
	existing.UsedByUUID = uuid.Must(uuid.NewV4())
	aa2.AddOrUpdateIoBundle(log, existing)

	// Update with a bare bundle — all preserved fields should survive
	bare := IoBundle{
		Type:     IoNetEth,
		Phylabel: "eth0",
		Ifname:   "eth0-new",
	}
	aa2.AddOrUpdateIoBundle(log, bare)

	got := aa2.LookupIoBundlePhylabel("eth0")
	require.NotNil(t, got)
	assert.Equal(t, existing.UsedByUUID, got.UsedByUUID)
	assert.True(t, got.IsPCIBack)
	assert.True(t, got.KeepInHost)
	assert.Equal(t, "0000:01:00.0", got.PciLong)
	assert.Equal(t, "16", got.Irq)
	assert.Equal(t, "3f8-3ff", got.Ioports)
	assert.Equal(t, "/dev/ttyS0", got.Serial)
	assert.Equal(t, "1:2", got.UsbAddr)
	assert.Equal(t, "0951:1666", got.UsbProduct)
	assert.Equal(t, "unique-id", got.Unique)
	assert.Equal(t, "aa:bb:cc:dd:ee:ff", got.MacAddr)
	assert.Equal(t, map[string]string{"k": "v"}, got.Cbattr)
}

// HasAdapterChanged — remaining diff branches

func TestHasAdapterChangedRemainingBranches(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	base2 := IoBundle{
		Type:            IoNetEth,
		Phylabel:        "eth0",
		Logicallabel:    "lbl",
		AssignmentGroup: "grp",
		Ifname:          "eth0",
		PciLong:         "0000:01:00.0",
		Serial:          "s1",
		UsbAddr:         "1:1",
		UsbProduct:      "1234:5678",
		Irq:             "5",
		Ioports:         "3f8",
		Usage:           zcommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	}

	makePhyAdapter := func(ib IoBundle) PhysicalIOAdapter {
		return PhysicalIOAdapter{
			Ptype:        zcommon.PhyIoType_PhyIoNetEth,
			Phylabel:     ib.Phylabel,
			Logicallabel: ib.Logicallabel,
			Assigngrp:    ib.AssignmentGroup,
			Phyaddr: PhysicalAddress{
				Ifname:     ib.Ifname,
				PciLong:    ib.PciLong,
				Serial:     ib.Serial,
				UsbAddr:    ib.UsbAddr,
				UsbProduct: ib.UsbProduct,
				Irq:        ib.Irq,
				Ioports:    ib.Ioports,
			},
			Usage: ib.Usage,
		}
	}

	// PciLong diff
	pa := makePhyAdapter(base2)
	pa.Phyaddr.PciLong = "9999:99:99.0"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// Serial diff
	pa = makePhyAdapter(base2)
	pa.Phyaddr.Serial = "s2"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// UsbAddr diff
	pa = makePhyAdapter(base2)
	pa.Phyaddr.UsbAddr = "2:2"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// UsbProduct diff
	pa = makePhyAdapter(base2)
	pa.Phyaddr.UsbProduct = "9999:9999"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// Irq diff
	pa = makePhyAdapter(base2)
	pa.Phyaddr.Irq = "99"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// Ioports diff
	pa = makePhyAdapter(base2)
	pa.Phyaddr.Ioports = "9f8"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// AssignmentGroup diff
	pa = makePhyAdapter(base2)
	pa.Assigngrp = "grp2"
	assert.True(t, base2.HasAdapterChanged(log, pa))

	// Usage diff
	pa = makePhyAdapter(base2)
	pa.Usage = zcommon.PhyIoMemberUsage_PhyIoUsageDedicated
	assert.True(t, base2.HasAdapterChanged(log, pa))
}

// HasAdapterChanged — Vfs diff branch

func TestHasAdapterChangedVfsDiff(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	ib := IoBundle{
		Type:     IoNetEth,
		Phylabel: "eth0",
		Ifname:   "eth0",
	}
	pa := PhysicalIOAdapter{
		Ptype:    zcommon.PhyIoType_PhyIoNetEth,
		Phylabel: "eth0",
		Phyaddr:  PhysicalAddress{Ifname: "eth0"},
	}
	// No Vfs in either → no change
	assert.False(t, ib.HasAdapterChanged(log, pa))

	// Vfs differs → changed
	pa.Vfs.Count = 2
	assert.True(t, ib.HasAdapterChanged(log, pa))
}

// HasErrorByType — ioBundleErrorBase branch (typeStr from base.TypeStr)

func TestHasErrorByTypeIoBundleBase(t *testing.T) {
	iobe := IOBundleError{}
	iobe.Append(ErrOwnParent{})

	// Passing the ioBundleErrorBase directly — covers the base.TypeStr path
	internalErr := ioBundleErrorBase{
		ErrStr:  "some error",
		TypeStr: "types.ErrOwnParent",
	}
	assert.True(t, iobe.HasErrorByType(internalErr))

	// TypeStr that doesn't match
	internalErr2 := ioBundleErrorBase{
		ErrStr:  "other error",
		TypeStr: "types.ErrParentAssigngrpMismatch",
	}
	assert.False(t, iobe.HasErrorByType(internalErr2))
}

// IOBundleError.Empty and ErrorTime

func TestIOBundleErrorEmptyAndErrorTime(t *testing.T) {
	iobe := IOBundleError{}
	assert.True(t, iobe.Empty())
	assert.True(t, iobe.ErrorTime().IsZero())

	iobe.Append(errors.New("test error"))
	assert.False(t, iobe.Empty())
	assert.False(t, iobe.ErrorTime().IsZero())
}

func TestIoBundleErrorRemove(t *testing.T) {
	errs := []error{
		fmt.Errorf("some error"),
		ErrOwnParent{},
		ErrParentAssigngrpMismatch{},
		ErrEmptyAssigngrpWithParent{},
		ErrCycleDetected{},
		newIoBundleCollisionErr(),
	}
	iob := IoBundle{
		Error: IOBundleError{
			TimeOfError: time.Time{},
		},
	}

	for _, err := range errs {
		iob.Error.Append(err)
	}

	iob.Error.removeByType(ErrOwnParent{})

	if len(iob.Error.Errors) != 5 {
		for _, err := range iob.Error.Errors {
			t.Logf("\t- %s -- %v", err.TypeStr, err)
		}

		t.Fatalf("expected only 5 errors, but got %d", len(iob.Error.Errors))
	}
}

// AssignableAdapters.Key / LogKey / LogCreate / LogModify / LogDelete

func TestAssignableAdaptersLogKey(t *testing.T) {
	aa := AssignableAdapters{}
	assert.Equal(t, "global", aa.Key())
	assert.Contains(t, aa.LogKey(), "global")
}

func TestAssignableAdaptersLogCreateModifyDelete(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.TraceLevel)
	log := base.NewSourceLogObject(logger, t.Name(), 0) //nolint:staticcheck
	aa := AssignableAdapters{}
	aa.LogCreate(log)
	assert.NotEmpty(t, buf.String())
	aa.LogModify(log, aa)
	aa.LogDelete(log)
}

func TestIsSharedHostDevice(t *testing.T) {
	shared := zcommon.PhyIoMemberUsage_PhyIoUsageShared
	tests := []struct {
		name string
		ib   IoBundle
		want bool
	}{
		{"shared GPU", IoBundle{Type: IoHDMI, PciLong: "0000:7a:00.0", Usage: shared}, true},
		{"dedicated GPU", IoBundle{Type: IoHDMI, PciLong: "0000:7a:00.0",
			Usage: zcommon.PhyIoMemberUsage_PhyIoUsageDedicated}, false},
		{"GPU without usage", IoBundle{Type: IoHDMI, PciLong: "0000:7a:00.0",
			Usage: zcommon.PhyIoMemberUsage_PhyIoUsageNone}, false},
		{"shared GPU without PCI address", IoBundle{Type: IoHDMI, Usage: shared}, false},
		{"shared GPU audio function", IoBundle{Type: IoAudio, PciLong: "0000:7a:00.1", Usage: shared}, false},
		{"shared NIC", IoBundle{Type: IoNetEth, PciLong: "0000:e3:00.0", Usage: shared}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ib := tt.ib
			assert.Equal(t, tt.want, IsSharedHostDevice(&ib))
		})
	}
}

// TestHasAdapterChangedUsage pins what Shared GPUs rely on: a usage change
// alone makes domainmgr re-evaluate the adapter's group.
func TestHasAdapterChangedUsage(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	gpu := PhysicalIOAdapter{
		Ptype:     zcommon.PhyIoType_PhyIoHDMI,
		Phylabel:  "VGA4",
		Assigngrp: "group22",
		Phyaddr:   PhysicalAddress{PciLong: "0000:ae:00.0"},
		Usage:     zcommon.PhyIoMemberUsage_PhyIoUsageNone,
		Vfs:       sriov.VFList{Data: []sriov.EthVF{}},
	}
	ib := IoBundleFromPhyAdapter(log, gpu)
	assert.False(t, ib.HasAdapterChanged(log, gpu))

	gpu.Usage = zcommon.PhyIoMemberUsage_PhyIoUsageShared
	assert.True(t, ib.HasAdapterChanged(log, gpu))
}
