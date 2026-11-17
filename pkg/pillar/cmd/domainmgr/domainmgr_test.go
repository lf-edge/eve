// Copyright (c) 2017-2018 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Manage Xen guest domains based on the subscribed collection of DomainConfig
// and publish the result in a collection of DomainStatus structs.
// We run a separate go routine for each domU to be able to boot and halt
// them concurrently and also pick up their state periodically.

package domainmgr

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/cloudconfig"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func init() {
	if logger == nil || log == nil {
		logger, log = agentlog.Init(agentName)
	}

	if hyper == nil {
		var err error
		hyper, err = hypervisor.GetHypervisor("null")
		if err != nil {
			panic(err)
		}
	}
}

func TestFetchEnvVariablesFromCloudInit(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "domainmgr", 0)
	type fetchEnvVar struct {
		cloudInitStr string
		expectOutput map[string]string
	}
	// testStrings are base 64 encoded strings which will contain
	// environment variables which user will pass in custom config
	// template in the manifest.
	// testString1 contains FOO=BAR environment variables which will
	// be set inside container.
	testString1 := "Rk9PPUJBUg=="
	// testString2 contains SQL_ROOT_PASSWORD=$omeR&NdomPa$$word environment variables which will
	// be set inside container.
	testString2 := "U1FMX1JPT1RfUEFTU1dPUkQ9JG9tZVImTmRvbVBhJCR3b3Jk"
	// testString3 contains PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	// environment variables which will be set inside container.
	testString3 := "UEFUSD0vdXNyL2xvY2FsL3NiaW46L3Vzci9sb2NhbC9iaW46L3Vzci9zYmluOi91c3IvYmluOi9zYmluOi9iaW4="
	// testString4 contains FOO=1 2 (with space in between)
	// environment variables which will be set inside container.
	testString4 := "Rk9PPTEgMg=="
	// testString5 contains
	// FOO1=BAR1
	// FOO2=		[Without value]
	// FOO3			[Only key without delimiter]
	// FOO4=BAR4
	// environment variables which will be set inside container.
	testString5 := "Rk9PMT1CQVIxCkZPTzI9CkZPTzMKRk9PND1CQVI0"
	// testString6 contains
	// JSON=[ { \"title\":\"Atlas of the World (second edition - 1987)\",\"lent\":true} ]
	// a JSON document whose double quotes are written as \"
	testString6 := "SlNPTj1bIHsgXCJ0aXRsZVwiOlwiQXRsYXMgb2YgdGhlIFdvcmxkIChzZWNvbmQgZWRpdGlvbiAtIDE5ODcpXCIsXCJsZW50XCI6dHJ1ZX0gXQ=="
	testFetchEnvVar := map[string]fetchEnvVar{
		"Test env var 1": {
			cloudInitStr: testString1,
			expectOutput: map[string]string{
				"FOO": "BAR",
			},
		},
		"Test env var 2": {
			cloudInitStr: testString2,
			expectOutput: map[string]string{
				"SQL_ROOT_PASSWORD": "$omeR&NdomPa$$word",
			},
		},
		"Test env var 3": {
			cloudInitStr: testString3,
			expectOutput: map[string]string{
				"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			},
		},
		"Test env var 4": {
			cloudInitStr: testString4,
			expectOutput: map[string]string{
				"FOO": "1 2",
			},
		},
		"Negative test env var 5": {
			cloudInitStr: testString5,
		},
		"Test env var 6": {
			cloudInitStr: testString6,
			expectOutput: map[string]string{
				"JSON": `[ { "title":"Atlas of the World (second edition - 1987)","lent":true} ]`,
			},
		},
	}
	for testname, test := range testFetchEnvVar {
		t.Logf("Running test case %s", testname)
		envMap, err := decodeAndParseEnvVariablesFromCloudInit(test.cloudInitStr)
		switch testname {
		case "Negative test env var 5":
			if err == nil {
				t.Errorf("Fetching env variable from cloud init passed, expecting it to be failed.")
			}
		default:
			if err != nil {
				t.Errorf("Fetching env variable from cloud init failed: %v", err)
			}
			if !reflect.DeepEqual(envMap, test.expectOutput) {
				t.Errorf("Env map ( %v ) != Expected value ( %v )", envMap, test.expectOutput)
			}
		}
	}
}

func decodeAndParseEnvVariablesFromCloudInit(ciStr string) (map[string]string, error) {
	ud, err := base64.StdEncoding.DecodeString(ciStr)
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed %s", err)
	}

	if cloudconfig.IsCloudConfig(string(ud)) { // treat like the cloud-init config
		cc, err := cloudconfig.ParseCloudConfig(string(ud))
		if err != nil {
			return nil, err
		}
		return parseEnvVariablesFromCloudInit(cc.RunCmd)
	} else { // treat like the key value map for envs (old syntax)
		envPairs := strings.Split(string(ud), "\n")
		return parseEnvVariablesFromCloudInit(envPairs)
	}
}

// TestEnvVarsToUserData checks how the variables of the user-data are
// rendered for the cidata disk of an HV=k shim VM, whose init sources the
// lines. A value of a plain NAME=value line has to arrive as it is. A value
// of a runcmd entry is shell text, and nothing but what the shell expands in
// it may change.
func TestEnvVarsToUserData(t *testing.T) {
	envVars := map[string]string{
		"JSON":   `[ { "title":"Atlas","lent":true} ]`,
		"DOLLAR": `$HOME and \$HOME`,
		"QUOTE":  `it's`,
		"SHARE":  `\\server\share\`,
	}
	tests := []struct {
		name   string
		expand bool
		want   string
	}{
		{
			name: "plain lines",
			want: `DOLLAR='$HOME and \$HOME'` + "\n" +
				`JSON='[ { "title":"Atlas","lent":true} ]'` + "\n" +
				`QUOTE='it'\''s'` + "\n" +
				`SHARE='\\server\share\'` + "\n",
		},
		{
			name:   "runcmd",
			expand: true,
			want: `DOLLAR="$HOME and \$HOME"` + "\n" +
				`JSON="[ { \"title\":\"Atlas\",\"lent\":true} ]"` + "\n" +
				`QUOTE="it's"` + "\n" +
				`SHARE="\\\\server\\share\\"` + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := envVarsToUserData(envVars, tt.expand); got != tt.want {
				t.Errorf("unexpected user-data\nwant:\n%s\n got:\n%s", tt.want, got)
			}
		})
	}
}

// Definitions of various cloud-init multi-part messages

var ciGood = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciNoct = `MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciNoboundary = `Content-Type: multipart/mixed"
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciNotmultipart = `Content-Type: text/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciNofile = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciNocd = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit

--===============dZOZMyOGZ9KiSApI==--
`

var ciSubdirs = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="a/b/commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="a/c/../../empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciEscape = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="a/../../commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="a/c/../../empty.txt"

--===============dZOZMyOGZ9KiSApI==--
`

var ciTruncated = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="empty.txt"

`

var ciTruncatedOne = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

--===============dZOZMyOGZ9KiSApI==
Content-Type: text/plain; charset="us-ascii"
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Content-Disposition: attachment; filename="commands.txt"

echo "Hello World!"



--===============dZOZMyOGZ9KiSApI==
`

var ciTruncatedZero = `Content-Type: multipart/mixed; boundary="===============dZOZMyOGZ9KiSApI=="
MIME-Version: 1.0

`

func TestHandleMimeMultipart(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "domainmgr", 0)
	testMatrix := map[string]struct {
		ciStr           string
		expectMultipart bool
		expectFail      bool
		expectFiles     []string
		expectDirs      []string
	}{
		"Test empty": {
			ciStr:           "",
			expectMultipart: false,
			expectFail:      false,
		},
		"Test no Content-Type": {
			ciStr:           ciNoct,
			expectMultipart: false,
			expectFail:      false,
		},
		"Test no boundary": {
			ciStr:           ciNoboundary,
			expectMultipart: false,
			expectFail:      false,
		},
		"Test not Content-Type multipart": {
			ciStr:           ciNotmultipart,
			expectMultipart: false,
			expectFail:      false,
		},
		"Test no filename": {
			ciStr:           ciNofile,
			expectMultipart: true,
			expectFail:      true,
		},
		"Test no Content-Disposition": {
			ciStr:           ciNocd,
			expectMultipart: true,
			expectFail:      true,
			expectFiles:     []string{"/commands.txt"},
		},
		"Test good": {
			ciStr:           ciGood,
			expectMultipart: true,
			expectFail:      false,
			expectFiles:     []string{"/commands.txt", "/empty.txt"},
		},
		"Test subdirs": {
			ciStr:           ciSubdirs,
			expectMultipart: true,
			expectFail:      false,
			expectFiles:     []string{"/a/b/commands.txt", "/empty.txt"},
			expectDirs:      []string{"/a", "/a/b"},
		},
		"Test escape": {
			ciStr:           ciEscape,
			expectMultipart: true,
			expectFail:      true,
		},
		"Test truncated": {
			ciStr:           ciTruncated,
			expectMultipart: true,
			expectFail:      true,
			expectFiles:     []string{"/commands.txt", "/empty.txt"},
		},
		"Test truncated one": {
			ciStr:           ciTruncatedOne,
			expectMultipart: true,
			expectFail:      false,
			expectFiles:     []string{"/commands.txt"},
		},
		"Test truncated zero": {
			ciStr:           ciTruncatedZero,
			expectMultipart: true,
			expectFail:      true,
		},
	}
	dir, err := os.MkdirTemp("", "domainmgr_test")
	assert.Nil(t, err)
	if err != nil {
		return
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		mydir := dir + "/" + testname
		err = os.Mkdir(mydir, 0700)
		assert.Nil(t, err)
		if err != nil {
			continue
		}
		ok, err := handleMimeMultipart(mydir, test.ciStr, true)
		assert.Equal(t, test.expectMultipart, ok)
		if test.expectFail {
			assert.NotNil(t, err)
		} else {
			assert.Nil(t, err)
		}
		var files []string
		var dirs []string
		err = filepath.Walk(mydir, func(path string, info os.FileInfo, e error) error {
			if e != nil {
				return e
			}
			// Update files and dirs except top level dir
			filename := strings.TrimPrefix(path, mydir)
			if info.Mode().IsRegular() {
				files = append(files, filename)
			} else if info.Mode().IsDir() && filename != "" {
				dirs = append(dirs, filename)
			}
			return nil
		})
		assert.Nil(t, err)
		if err != nil {
			continue
		}
		assert.Equal(t, len(test.expectFiles), len(files))
		if len(test.expectFiles) == len(files) {
			for i := range files {
				assert.Equal(t, test.expectFiles[i], files[i])
			}
		}
		assert.Equal(t, len(test.expectDirs), len(dirs))
		if len(test.expectDirs) == len(dirs) {
			for i := range dirs {
				assert.Equal(t, test.expectDirs[i], dirs[i])
			}
		}
	}
	os.RemoveAll(dir)
}

func TestUsbControllersNoImmediatePCIReserve(t *testing.T) {
	var pciLongs map[string]struct{}

	noPCIReserve := []types.IoBundle{
		{
			Type:                  types.IoUSBController,
			AssignmentGroup:       "",
			ParentAssignmentGroup: "",
			PciLong:               "00:01",
		},
	}

	setPciLongs := func(ioBundles []types.IoBundle) {
		pciLongs = make(map[string]struct{})
		for p := range usbControllersWithoutPCIReserve(ioBundles) {
			pciLongs[p] = struct{}{}
		}
	}
	setPciLongs(noPCIReserve)
	if len(pciLongs) > 0 {
		t.Fatalf("expected no controllers that should be reserved, but got %+v", pciLongs)
	}

	noPCIReserve = append(noPCIReserve, types.IoBundle{
		Type: types.IoUSBDevice,
	})

	setPciLongs(noPCIReserve)
	if len(pciLongs) != 1 {
		t.Fatalf("expected controller to be reserved for usb device, but got %+v", pciLongs)
	}

	noPCIReserveBecauseOfDifferentAssigngrp := []types.IoBundle{
		{
			Type:                  types.IoUSBController,
			AssignmentGroup:       "one",
			ParentAssignmentGroup: "",
			PciLong:               "00:01",
		},
		{
			Type:                  types.IoUSBDevice,
			AssignmentGroup:       "",
			ParentAssignmentGroup: "two",
		},
	}

	setPciLongs(noPCIReserveBecauseOfDifferentAssigngrp)
	if len(pciLongs) > 0 {
		t.Fatalf("expected no controllers that should be reserved, but got %+v", pciLongs)
	}

	noPCIReserveBecauseOfDifferentAssigngrp = append(noPCIReserveBecauseOfDifferentAssigngrp, types.IoBundle{
		Type: types.IoUSBDevice,
	})
	setPciLongs(noPCIReserveBecauseOfDifferentAssigngrp)
	if len(pciLongs) != 1 {
		t.Fatalf("expected controller to be reserved for usb device, but got %+v", pciLongs)
	}

	pciReserveBecauseOfMatchingAssigngrp := []types.IoBundle{
		{
			Type:                  types.IoUSBController,
			AssignmentGroup:       "one",
			ParentAssignmentGroup: "",
			PciLong:               "00:01",
		},
		{
			Type:                  types.IoUSBDevice,
			AssignmentGroup:       "",
			ParentAssignmentGroup: "one",
		},
	}
	setPciLongs(pciReserveBecauseOfMatchingAssigngrp)
	if len(pciLongs) != 1 {
		t.Fatalf("expected controller to be reserved for usb device, but got %+v", pciLongs)
	}

	pciReserveBecauseOfMatchingAssigngrp = append(pciReserveBecauseOfMatchingAssigngrp, types.IoBundle{
		Type:            types.IoUSBController,
		AssignmentGroup: "one",
		PciLong:         "00:02",
	})
	setPciLongs(pciReserveBecauseOfMatchingAssigngrp)
	if len(pciLongs) != 2 {
		t.Fatalf("expected both controllers to be reserved for usb device, but got %+v", pciLongs)
	}

	pciReserveBecauseOfMatchingAssigngrp = append(pciReserveBecauseOfMatchingAssigngrp, types.IoBundle{
		Type:            types.IoUSBController,
		AssignmentGroup: "two", // no usb device depends on it, therefore pci reservation can be done
		PciLong:         "00:03",
	})
	setPciLongs(pciReserveBecauseOfMatchingAssigngrp)
	if len(pciLongs) != 2 {
		t.Fatalf("expected both controllers to be reserved for usb device, but got %+v", pciLongs)
	}

	pciReserveBecauseOfMatchingAssigngrp = append(pciReserveBecauseOfMatchingAssigngrp, types.IoBundle{
		Type:                  types.IoUSBDevice,
		ParentAssignmentGroup: "",
	})
	setPciLongs(pciReserveBecauseOfMatchingAssigngrp)
	if len(pciLongs) != 3 {
		t.Fatalf("expected all three controllers to be reserved for usb device, but got %+v", pciLongs)
	}
}

func TestConfigEnableUsbUpdatePortAndPciBackIoBundle(t *testing.T) {
	assignableAdapters := types.AssignableAdapters{
		IoBundleList: []types.IoBundle{
			{
				Phylabel:        "IoUSB",
				Type:            types.IoUSBController,
				KeepInHost:      false,
				AssignmentGroup: "1",
				PciLong:         "00:01",
			},
			{
				Phylabel:        "IoUSBController",
				Type:            types.IoUSBController,
				KeepInHost:      false,
				AssignmentGroup: "1",
				PciLong:         "00:01",
			},
			{
				Phylabel:              "IoUSBDevice",
				Type:                  types.IoUSBDevice,
				KeepInHost:            false,
				AssignmentGroup:       "2",
				ParentAssignmentGroup: "3",
			},
		},
	}
	ctx := &domainContext{
		assignableAdapters: &assignableAdapters,
		usbAccess:          true,
	}
	ib := &types.IoBundle{
		AssignmentGroup: "1",
	}

	updatePortAndPciBackIoBundle(ctx, ib)

	for _, ib := range ctx.assignableAdapters.IoBundleList {
		if (ib.Phylabel == "IoUSB" || ib.Phylabel == "IoUSBController") && !ib.KeepInHost {
			t.Fatalf("IoBundle %+v should be kept in host", ib)
		}
		if ib.Phylabel == "IoUSBDevice" && ib.KeepInHost {
			t.Fatalf("IoBundle %+v should not be kept in host", ib)
		}
	}

	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].KeepInHost = false
	}
	ib.KeepInHost = false

	ctx.usbAccess = false
	updatePortAndPciBackIoBundle(ctx, ib)

	for _, ib := range ctx.assignableAdapters.IoBundleList {
		if (ib.Phylabel == "IoUSB" || ib.Phylabel == "IoUSBController") && ib.KeepInHost {
			t.Fatalf("IoBundle %+v should be not kept in host", ib)
		}
		if ib.Phylabel == "IoUSBDevice" && ib.KeepInHost {
			t.Fatalf("IoBundle %+v should not be kept in host", ib)
		}
	}
}

// TestMistypedNetworkPortKeptInHost covers a device model that assigns a device
// a non-network type (here a GPU) even though its PCI address is in fact backing
// a network port. The device must be kept in the host rather than reserved to
// pciback, which would unbind the live port.
func TestMistypedNetworkPortKeptInHost(t *testing.T) {
	const pciLong = "0000:06:00.0"
	assignableAdapters := types.AssignableAdapters{
		IoBundleList: []types.IoBundle{
			{
				Phylabel:        "mislabeled",
				Logicallabel:    "mislabeled",
				Type:            types.IoHDMI,
				AssignmentGroup: "1",
				PciLong:         pciLong,
			},
		},
	}
	ctx := &domainContext{
		assignableAdapters: &assignableAdapters,
		deviceNetworkStatus: types.DeviceNetworkStatus{
			Ports: []types.NetworkPortStatus{
				{IfName: "eth0", PciLong: pciLong},
			},
		},
	}
	ib := &types.IoBundle{AssignmentGroup: "1"}

	updatePortAndPciBackIoBundle(ctx, ib)

	for _, b := range ctx.assignableAdapters.IoBundleList {
		if b.Phylabel != "mislabeled" {
			continue
		}
		if !b.KeepInHost {
			t.Fatalf("IoBundle %+v should be kept in host: its PCI address is in "+
				"use as a network port", b)
		}
		// The model/hardware inconsistency must be reported to the controller as
		// an advisory warning (not a hard error).
		if b.Error.Empty() || !b.Error.IsOnlyWarnings() {
			t.Fatalf("IoBundle %+v should carry a warning about the type mismatch, got %q",
				b, b.Error.String())
		}
		if !strings.Contains(b.Error.String(), pciLong) {
			t.Fatalf("warning should identify the PCI address %s, got %q", pciLong, b.Error.String())
		}
	}
}

// TestVfsAssignedToPciBackWhileTestingStarts covers a race with SR-IOV VFs:
// NIM can start testing a network config at any point while domainmgr hands
// the VFs to pciback. VFs handled after that point used to be held back like
// regular NICs, so only a part of them was passed through.
func TestVfsAssignedToPciBackWhileTestingStarts(t *testing.T) {
	const numVfs = 4
	// NIM starts testing right before the VF with this index is handled;
	// numVfs stands for after the last one.
	for testingStartsAt := 0; testingStartsAt <= numVfs; testingStartsAt++ {
		name := fmt.Sprintf("testing starts before VF %d", testingStartsAt)
		t.Run(name, func(t *testing.T) {
			ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
			pubAA, err := ps.NewPublication(pubsub.PublicationOptions{
				AgentName: agentName,
				TopicType: types.AssignableAdapters{},
			})
			if err != nil {
				t.Fatal(err)
			}
			aa := &types.AssignableAdapters{}
			ctx := &domainContext{
				assignableAdapters:    aa,
				pubAssignableAdapters: pubAA,
			}
			dns := types.DeviceNetworkStatus{DPCKey: "zedagent"}
			handleDNSImpl(ctx, "global", dns)

			addAdapter := func(ib types.IoBundle) {
				t.Cleanup(func() { _ = hyper.PCIRelease(ib.PciLong) })
				aa.AddOrUpdateIoBundle(log, ib)
				updatePortAndPciBackIoBundle(ctx, aa.LookupIoBundlePhylabel(ib.Phylabel))
			}
			for i := 0; i <= numVfs; i++ {
				if i == testingStartsAt {
					dns.Testing = true
					handleDNSImpl(ctx, "global", dns)
				}
				if i == numVfs {
					break
				}
				label := fmt.Sprintf("eth1vf%d", i)
				addAdapter(types.IoBundle{
					Phylabel:        label,
					Type:            types.IoNetEthVF,
					AssignmentGroup: label,
					PciLong:         fmt.Sprintf("0000:b3:%02x.0", 0x10+i),
				})
			}
			// A regular NIC is held back while testing, as it might become a port.
			addAdapter(types.IoBundle{
				Phylabel:        "eth2",
				Type:            types.IoNetEth,
				AssignmentGroup: "eth2",
				PciLong:         "0000:b4:00.0",
			})

			for _, ib := range aa.IoBundleList {
				if ib.Type == types.IoNetEthVF && !ib.IsPCIBack {
					t.Errorf("VF %s (%s) should be assigned to pciback",
						ib.Phylabel, ib.PciLong)
				}
				if ib.Type == types.IoNetEth && ib.IsPCIBack {
					t.Errorf("NIC %s (%s) should not be assigned to pciback "+
						"during network testing", ib.Phylabel, ib.PciLong)
				}
			}
		})
	}
}

// TestReserveAdaptersWarningVsError checks that an advisory warning on an I/O
// bundle leaves the adapter assignable, while a hard error refuses it and is
// the only text reported back.
func TestReserveAdaptersWarningVsError(t *testing.T) {
	const hardErr = "device is missing"
	const warnStr = "renamed to match the model"

	newCtx := func(t *testing.T, aa *types.AssignableAdapters) *domainContext {
		t.Helper()
		ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
		pubAA, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.AssignableAdapters{},
		})
		if err != nil {
			t.Fatal(err)
		}
		pubCap, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.Capabilities{},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := pubCap.Publish("global", types.Capabilities{IOVirtualization: true}); err != nil {
			t.Fatal(err)
		}
		return &domainContext{
			assignableAdapters:    aa,
			pubAssignableAdapters: pubAA,
			pubCapabilities:       pubCap,
		}
	}

	newBundle := func() types.IoBundle {
		return types.IoBundle{
			Phylabel:        "eth1",
			Logicallabel:    "eth1",
			Type:            types.IoNetEth,
			AssignmentGroup: "eth1",
			PciLong:         "0000:06:00.0",
		}
	}

	appUUID, err := uuid.FromString("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	if err != nil {
		t.Fatal(err)
	}
	config := types.DomainConfig{
		UUIDandVersion: types.UUIDandVersion{UUID: appUUID},
		IoAdapterList:  []types.IoAdapter{{Type: types.IoNetEth, Name: "eth1"}},
	}

	t.Run("warning only", func(t *testing.T) {
		ib := newBundle()
		ib.Error.SetSourceErrors(types.ErrIoBundleRename{}, true, false, []string{warnStr})
		aa := &types.AssignableAdapters{IoBundleList: []types.IoBundle{ib}}
		ctx := newCtx(t, aa)

		if d := reserveAdapters(ctx, config); d != nil {
			t.Fatalf("adapter carrying only a warning must stay assignable, refused with %q", d.Error)
		}
		if aa.IoBundleList[0].UsedByUUID != appUUID {
			t.Fatalf("adapter should be reserved for %s, got %s",
				appUUID, aa.IoBundleList[0].UsedByUUID)
		}
	})

	t.Run("hard error", func(t *testing.T) {
		ib := newBundle()
		ib.Error.SetSourceErrors(types.ErrIoBundleMissingDevice{}, false, false, []string{hardErr})
		aa := &types.AssignableAdapters{IoBundleList: []types.IoBundle{ib}}
		ctx := newCtx(t, aa)

		d := reserveAdapters(ctx, config)
		if d == nil {
			t.Fatal("adapter carrying a hard error must be refused")
		}
		if !strings.Contains(d.Error, hardErr) {
			t.Fatalf("refusal should quote %q, got %q", hardErr, d.Error)
		}
		if aa.IoBundleList[0].UsedByUUID != nilUUID {
			t.Fatalf("refused adapter must not be reserved, got %s",
				aa.IoBundleList[0].UsedByUUID)
		}
	})

	t.Run("warning and hard error", func(t *testing.T) {
		ib := newBundle()
		ib.Error.SetSourceErrors(types.ErrIoBundleRename{}, true, false, []string{warnStr})
		ib.Error.SetSourceErrors(types.ErrIoBundleMissingDevice{}, false, false, []string{hardErr})
		aa := &types.AssignableAdapters{IoBundleList: []types.IoBundle{ib}}
		ctx := newCtx(t, aa)

		d := reserveAdapters(ctx, config)
		if d == nil {
			t.Fatal("adapter carrying a hard error must be refused")
		}
		if !strings.Contains(d.Error, hardErr) {
			t.Fatalf("refusal should quote %q, got %q", hardErr, d.Error)
		}
		if strings.Contains(d.Error, warnStr) {
			t.Fatalf("refusal should not quote the advisory warning, got %q", d.Error)
		}
	})
}

// TestVgaConsoleWanted covers the host console framebuffer decision: it must be
// detached whenever the boot VGA display (e.g. an Intel iGPU) is assigned to an
// application, even though debug.enable.vga keeps VGA access enabled.
func TestVgaConsoleWanted(t *testing.T) {
	const bootVgaPci = "0000:00:02.0"
	const otherGpuPci = "0000:01:00.0"

	savedIsBootVga := isBootVga
	isBootVga = func(long string) (bool, error) {
		return long == bootVgaPci, nil
	}
	defer func() { isBootVga = savedIsBootVga }()

	appUUID, err := uuid.FromString("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	if err != nil {
		t.Fatal(err)
	}

	newCtx := func(vgaAccess bool, usedBy uuid.UUID, pciLong string) *domainContext {
		return &domainContext{
			vgaAccess: vgaAccess,
			assignableAdapters: &types.AssignableAdapters{
				IoBundleList: []types.IoBundle{
					{
						Phylabel:        "gpu",
						Type:            types.IoHDMI,
						AssignmentGroup: "1",
						PciLong:         pciLong,
						UsedByUUID:      usedBy,
					},
				},
			},
		}
	}

	testCases := []struct {
		name   string
		ctx    *domainContext
		wantOn bool
	}{
		{
			name:   "unassigned boot VGA, VGA access enabled",
			ctx:    newCtx(true, nilUUID, bootVgaPci),
			wantOn: true,
		},
		{
			name:   "boot VGA assigned to an app",
			ctx:    newCtx(true, appUUID, bootVgaPci),
			wantOn: false,
		},
		{
			name:   "non-boot GPU assigned to an app",
			ctx:    newCtx(true, appUUID, otherGpuPci),
			wantOn: true,
		},
		{
			name:   "VGA access disabled",
			ctx:    newCtx(false, nilUUID, bootVgaPci),
			wantOn: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := vgaConsoleWanted(tc.ctx); got != tc.wantOn {
				t.Fatalf("vgaConsoleWanted() = %t, want %t", got, tc.wantOn)
			}
		})
	}
}
