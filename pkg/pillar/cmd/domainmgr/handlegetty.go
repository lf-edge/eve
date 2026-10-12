// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	"github.com/shirou/gopsutil/process"
)

// localAccessDisabled reports whether /config/local_access_disabled is
// present. Indirection so that tests can fake it.
var localAccessDisabled = utils.LocalAccessDisabled

// allowLocalAccess applies /config/local_access_disabled on top of a
// configured debug.enable.usb/vga/console value: with the flag file present,
// local access stays off whatever the configuration says.
func allowLocalAccess(configured bool) bool {
	return configured && !localAccessDisabled()
}

// gettyStarted records that a getty loop is running, whether init or
// domainmgr started it.
var gettyStarted bool

// gettyLoopPids returns the pids of the rungetty.sh loops (one per console)
// alive on the host, whichever of init or domainmgr started them. Pillar runs
// in the host pid namespace, so the init-started loops are visible too.
// Indirection so that tests can fake the process table.
var gettyLoopPids = func() ([]int32, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}
	var pids []int32
	for _, p := range procs {
		cmdline, _ := p.Cmdline()
		if strings.Contains(cmdline, "rungetty.sh") {
			pids = append(pids, p.Pid)
		}
	}
	return pids, nil
}

// signalProcess sends sig to pid.
var signalProcess = func(pid int32, sig syscall.Signal) error {
	proc, err := os.FindProcess(int(pid))
	if err != nil {
		return err
	}
	return proc.Signal(sig)
}

// spawnGetty runs rungetty.sh on the host, which starts a getty loop on every
// console named on the kernel command line and returns (INITGETTY).
var spawnGetty = func() error {
	args := []string{"/hostfs", "/bin/sh", "-c", "INITGETTY=true INSECURE=true /usr/bin/rungetty.sh"}
	cmd := exec.Command("chroot", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// startGetty makes sure a getty loop is running. One that init started
// (because getty is on the kernel command line) is taken over rather than
// duplicated, so that stopGetty can stop it later.
func startGetty(log *base.LogObject) {
	if gettyStarted {
		log.Noticeln("getty already started")
		return
	}
	pids, err := gettyLoopPids()
	if err != nil {
		log.Errorf("Cannot list processes: %v", err)
	}
	if len(pids) > 0 {
		log.Noticef("getty already running (pids %v), taking it over", pids)
		gettyStarted = true
		return
	}
	if err := spawnGetty(); err != nil {
		log.Fatalf("failed to start getty: %v", err)
	}
	log.Noticeln("getty started")
	gettyStarted = true
}

// stopGetty stops every getty loop on the host, including one that init
// started because getty is on the kernel command line: the configuration,
// not the boot arguments, decides whether the console is open. USR1 makes
// rungetty.sh kill its getty and exit instead of respawning it.
func stopGetty(log *base.LogObject) {
	pids, err := gettyLoopPids()
	if err != nil {
		log.Errorf("Cannot list processes: %v", err)
		return
	}
	for _, pid := range pids {
		if err := signalProcess(pid, syscall.SIGUSR1); err != nil {
			log.Errorf("Failed to signal pid %d: %v", pid, err)
		}
	}
	if len(pids) > 0 {
		log.Noticef("getty stopped (pids %v)", pids)
	}
	gettyStarted = false
}
