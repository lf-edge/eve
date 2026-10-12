// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"os"
	"os/exec"
	"strings"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/utils"
)

// cmdlineGettyFlag should be aligned with grub.cfg in grub and 001-getty in dom0-ztools
const cmdlineGettyFlag = "getty"

// localAccessDisabled reports whether /config/local_access_disabled is
// present. Indirection so that tests can fake it.
var localAccessDisabled = utils.LocalAccessDisabled

// allowLocalAccess applies /config/local_access_disabled on top of a
// configured debug.enable.usb/vga/console value: with the flag file present,
// local access stays off whatever the configuration says.
func allowLocalAccess(configured bool) bool {
	return configured && !localAccessDisabled()
}

var gettyStarted bool

func hasInitGettyStarted(log *base.LogObject) bool {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log.Errorf("cannot read /proc/cmdline: %v", err)
		return false
	}
	bootArgs := strings.Fields(string(data))
	for _, arg := range bootArgs {
		if arg == cmdlineGettyFlag {
			return true
		}
	}
	return false
}

func startGetty(log *base.LogObject) {
	if gettyStarted {
		log.Noticeln("getty already started")
		return
	}
	if hasInitGettyStarted(log) {
		log.Noticeln("getty started in init")
		return
	}
	// INITGETTY option will run the script in background
	args := []string{"/hostfs", "/bin/sh", "-c", "INITGETTY=true INSECURE=true /usr/bin/rungetty.sh"}
	cmd := exec.Command("chroot", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatalf("failed to start getty: %v", err)
	}
	log.Noticeln("getty started")
	gettyStarted = true
}
