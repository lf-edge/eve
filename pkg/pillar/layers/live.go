// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package layers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/go-qemu/qmp"
)

const jobPoll = 200 * time.Millisecond

// qmpTimeout bounds one command to the VM, and the wait for a job to end
// once it was told to.
var qmpTimeout = 30 * time.Second

// MergeTimeout bounds the merge of a layer on a running VM. The merge of the
// layer that the guest writes to never ends if the guest writes faster than
// QEMU copies.
// shortcut: one limit for every volume size and disk, not measured on slow
// storage; make it depend on the progress of the job if good merges hit it.
var MergeTimeout = time.Hour

var (
	locksMu sync.Mutex
	locks   = map[string]*sync.Mutex{}
)

// AppLock returns the lock of an app. Whoever starts the QEMU of the app or
// changes which files its volumes consist of holds it, so that a QEMU never
// starts on files that are about to change.
func AppLock(app string) *sync.Mutex {
	locksMu.Lock()
	defer locksMu.Unlock()
	if locks[app] == nil {
		locks[app] = &sync.Mutex{}
	}
	return locks[app]
}

// ErrVMEnded is in the error of an action that had to end the VM of the app.
var ErrVMEnded = errors.New("the VM of the app was ended")

// VM is the QEMU of a running app, by its QMP socket. Every command is a
// session of its own: QEMU serves one at a time, and domainmgr asks for the
// status of the VM on the same socket.
type VM struct {
	Socket string
}

// Runs tells if a QEMU listens on the socket. An error other than "nobody
// there" is of a QEMU that is busy.
func (vm VM) Runs() bool {
	conn, err := net.DialTimeout("unix", vm.Socket, time.Second)
	if err != nil {
		return !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED)
	}
	_ = conn.Close()
	return true
}

func (vm VM) run(execute string, args, result interface{}) error {
	cmd, err := json.Marshal(map[string]interface{}{"execute": execute, "arguments": args})
	if args == nil {
		cmd, err = json.Marshal(map[string]interface{}{"execute": execute})
	}
	if err != nil {
		return err
	}
	// QEMU lets one session wait while it serves another. A connect that
	// finds both places taken is refused at once, and tried again here.
	var mon *qmp.SocketMonitor
	for busy := time.Now().Add(qmpTimeout); ; time.Sleep(100 * time.Millisecond) {
		mon, err = qmp.NewSocketMonitor("unix", vm.Socket, qmpTimeout)
		if !errors.Is(err, syscall.EAGAIN) || time.Now().After(busy) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", execute, err)
	}
	// Neither the greeting nor the answer has a deadline of its own, and a
	// QEMU that is busy with another session sends neither.
	timer := time.AfterFunc(qmpTimeout, func() { _ = mon.Disconnect() })
	var raw []byte
	if err = mon.Connect(); err == nil {
		raw, err = mon.Run(cmd)
	}
	if timer.Stop() {
		_ = mon.Disconnect()
	}
	if err != nil {
		return fmt.Errorf("%s: %w", execute, err)
	}
	if result == nil {
		return nil
	}
	var reply struct {
		Return json.RawMessage `json:"return"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return fmt.Errorf("%s: %w", execute, err)
	}
	return json.Unmarshal(reply.Return, result)
}

type qmpImage struct {
	Filename string    `json:"filename"`
	Backing  *qmpImage `json:"backing-image"`
}

// drive finds the drive of the VM that has the file open, as the image the
// guest writes to or as one below it. It returns the name of the drive and
// its files from the top down. The name is empty if no drive has the file.
// shortcut: the QMP client reads an answer of at most 64 KiB, which is about
// a dozen disks with layers; ask per drive if an app ever has more.
func (vm VM) drive(file string) (string, []string, error) {
	var drives []struct {
		Device   string `json:"device"`
		Inserted *struct {
			Image qmpImage `json:"image"`
		} `json:"inserted"`
	}
	if err := vm.run("query-block", nil, &drives); err != nil {
		return "", nil, err
	}
	for _, d := range drives {
		if d.Inserted == nil {
			continue
		}
		var files []string
		found := false
		for image := &d.Inserted.Image; image != nil; image = image.Backing {
			files = append(files, image.Filename)
			found = found || image.Filename == file
		}
		if found {
			return d.Device, files, nil
		}
	}
	return "", nil, nil
}

type qmpJob struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

// ErrNoRoom tells that a merge was given up because the guest wrote more
// than there was room for, see MergeRoom. It can be tried again.
var ErrNoRoom = errors.New("the guest wrote more during the merge than there was room for")

// waitJob waits until the job has the status, and returns the job. A job
// that ended otherwise, the deadline, or an error of goOn is an error.
func (vm VM) waitJob(id, status string, deadline time.Time, goOn ...func() error) (qmpJob, error) {
	for {
		for _, check := range goOn {
			if err := check(); err != nil {
				return qmpJob{}, err
			}
		}
		var jobs []qmpJob
		if err := vm.run("query-jobs", nil, &jobs); err != nil {
			// A look that failed says nothing about the job.
			if time.Now().After(deadline) || !vm.Runs() {
				return qmpJob{}, err
			}
			time.Sleep(jobPoll)
			continue
		}
		var job *qmpJob
		for i := range jobs {
			if jobs[i].ID == id {
				job = &jobs[i]
			}
		}
		switch {
		case job == nil:
			return qmpJob{}, fmt.Errorf("QEMU has no job %s", id)
		case time.Now().After(deadline):
			return *job, fmt.Errorf("job %s is %s, which is not %s in time", id, job.Status, status)
		case job.Status == status:
			return *job, nil
		case job.Status == "concluded" || job.Status == "null":
			return *job, fmt.Errorf("job %s ended before it was %s: %s", id, status, job.Error)
		}
		time.Sleep(jobPoll)
	}
}

// endJob waits for the end of the job and takes it off QEMU's list. It
// returns the error of the job.
func (vm VM) endJob(id string, deadline time.Time) error {
	job, err := vm.waitJob(id, "concluded", deadline)
	if err != nil {
		return err
	}
	if err := vm.run("job-dismiss", map[string]string{"id": id}, nil); err != nil {
		return err
	}
	if job.Error != "" {
		return fmt.Errorf("job %s: %s", id, job.Error)
	}
	return nil
}

// clearJob takes a job of an earlier merge out of the way that is still on
// QEMU's list, as after an answer that got lost.
func (vm VM) clearJob(log *base.LogObject, id string) error {
	var jobs []qmpJob
	if err := vm.run("query-jobs", nil, &jobs); err != nil {
		return err
	}
	for _, job := range jobs {
		if job.ID == id {
			return vm.cancelJob(log, id)
		}
	}
	return nil
}

// resume sets the guest going again. A guest that cannot be is not left
// standing: its VM is quit, and domainmgr starts the app again.
func (vm VM) resume(log *base.LogObject) error {
	var err error
	for try := 0; try < 3; try++ {
		if err = vm.run("cont", nil, nil); err == nil {
			return nil
		}
	}
	return vm.end(log, fmt.Errorf("its guest could not be set going again: %w", err))
}

// end ends a VM that cannot go on, for the reason why, and returns why with
// what became of the VM.
func (vm VM) end(log *base.LogObject, why error) error {
	if !vm.Runs() {
		// Gone by itself.
		return why
	}
	log.Errorf("the VM at %s is ended: %s", vm.Socket, why)
	if err := vm.quit(log); err != nil {
		return fmt.Errorf("the guest stands still and its VM could not be ended: %w, %s", err, why)
	}
	return fmt.Errorf("%w: %s", ErrVMEnded, why)
}

// quit ends the VM, with a kill if it takes no command: a guest that stands
// still must not be left behind as an app that runs.
func (vm VM) quit(log *base.LogObject) error {
	var err error
	for try := 0; try < 3; try++ {
		if err = vm.run("quit", nil, nil); err == nil || !vm.Runs() {
			return nil
		}
	}
	log.Errorf("quit of the VM at %s: %s, killing it", vm.Socket, err)
	// QEMU writes its pid next to its sockets.
	data, err := os.ReadFile(filepath.Join(filepath.Dir(vm.Socket), "pid"))
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return err
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

// cancelJob stops a job that did not make it and takes it off QEMU's list,
// so that the next one can use the drive. A job that has ended takes no
// cancel, but still has to go. cancelJob fails if the job may still be
// there: it can switch the VM to the image below at any moment.
func (vm VM) cancelJob(log *base.LogObject, id string) error {
	cerr := vm.run("block-job-cancel", map[string]interface{}{"device": id, "force": true}, nil)
	err := vm.endJob(id, time.Now().Add(qmpTimeout))
	log.Noticef("cancelJob(%s): %v, %v", id, cerr, err)
	var jobs []qmpJob
	if err := vm.run("query-jobs", nil, &jobs); err != nil {
		return err
	}
	for _, job := range jobs {
		if job.ID == id {
			return fmt.Errorf("job %s does not end: %v", id, err)
		}
	}
	return nil
}

// PrepareSwitch returns the switch of the VM to the given layers, which
// Create has made: from then on the VM writes to them, all from the same
// point in time. Without the switch the layers come into use at the next
// start of the VM. What has to be looked up is done here, so that the switch
// is one command to the VM: the guest is frozen while it runs.
func PrepareSwitch(log *base.LogObject, vm VM, layers []string) (func() error, error) {
	var actions []map[string]interface{}
	for _, layer := range layers {
		chain, err := Chain(log, volumeOfLayer(layer))
		if err != nil {
			return nil, err
		}
		if len(chain) < 2 || chain[0].Filename != layer {
			return nil, fmt.Errorf("layer %s is not the newest file of its volume", layer)
		}
		device, files, err := vm.drive(chain[1].Filename)
		if err != nil {
			return nil, err
		}
		if device == "" || files[0] != chain[1].Filename {
			return nil, fmt.Errorf("the VM does not write to %s", chain[1].Filename)
		}
		actions = append(actions, map[string]interface{}{
			"type": "blockdev-snapshot-sync",
			"data": map[string]string{"device": device, "snapshot-file": layer, "format": "qcow2", "mode": "existing"},
		})
	}
	return func() error {
		log.Noticef("Switch: %v", layers)
		err := vm.run("transaction", map[string]interface{}{"actions": actions}, nil)
		if err == nil {
			return nil
		}
		// The answer can get lost after the VM has switched.
		for _, layer := range layers {
			if _, files, qerr := vm.drive(layer); qerr != nil || len(files) == 0 || files[0] != layer {
				return err
			}
		}
		log.Warnf("Switch: the VM writes to the layers in spite of: %s", err)
		return nil
	}, nil
}

// Switch prepares the switch and makes it.
func Switch(log *base.LogObject, vm VM, layers []string) error {
	run, err := PrepareSwitch(log, vm, layers)
	if err != nil {
		return err
	}
	return run()
}

// DropUnused removes the layers at the top of the volume that the VM does
// not write to. A creation that failed before its switch can leave them, if
// its clean-up failed too. They are empty, and they would keep every later
// switch from finding the image the VM writes to.
func DropUnused(log *base.LogObject, vm VM, volumePath string) error {
	chain, err := Chain(log, volumePath)
	if err != nil {
		return err
	}
	for k, image := range chain {
		device, files, err := vm.drive(image.Filename)
		if err != nil {
			if !vm.Runs() {
				// No VM, no layer it could have missed.
				return nil
			}
			return err
		}
		if device == "" {
			continue
		}
		if k == 0 {
			return nil
		}
		if files[0] != image.Filename {
			return fmt.Errorf("the VM writes to %s, which volume %s does not have", files[0], volumePath)
		}
		if _, err := moveVolumePath(VolumePath(volumePath), image.Filename); err != nil {
			return err
		}
		for _, unused := range chain[:k] {
			log.Warnf("DropUnused: the VM never wrote to %s", unused.Filename)
			if err := os.Remove(unused.Filename); err != nil {
				return err
			}
		}
		return fileutils.DirSync(filepath.Dir(image.Filename))
	}
	// A volume that the VM has no drive for.
	return nil
}

// mergeLive merges the layer into the image below it on the running VM, see
// Delete. It tells if the VM had the layer open.
func mergeLive(log *base.LogObject, vm VM, volumePath, layer, below string, volumeSize uint64) (bool, error) {
	device, files, err := vm.drive(layer)
	if err != nil || device == "" {
		return false, err
	}
	job := "merge-" + device
	if err := vm.clearJob(log, job); err != nil {
		return true, err
	}
	deadline := time.Now().Add(MergeTimeout)
	if files[0] != layer {
		// The guest does not write to the layer. QEMU names the image
		// below in the header of the layer above when the job ends.
		args := map[string]interface{}{"device": device, "job-id": job, "top": layer, "base": below, "auto-dismiss": false}
		err := vm.run("block-commit", args, nil)
		if err == nil {
			err = vm.endJob(job, deadline)
		}
		if err != nil {
			_ = vm.cancelJob(log, job)
			// An answer can get lost after the VM has dropped the layer.
			if device, _, derr := vm.drive(layer); derr == nil && device == "" {
				log.Warnf("mergeLive(%s): done in spite of: %s", layer, err)
				err = nil
			}
		}
		return true, err
	}
	// The guest goes on writing to the layer, and all of it goes into the
	// image below as well. MergeRoom has room for the slack, and up to
	// half of the volume the layer and its copy fit into what is set
	// aside for the volume.
	limit := max(sizeOnDisk(layer)+mergeSlack, volumeSize/2)
	// Without base QEMU would merge down to the bottom.
	args := map[string]interface{}{"device": device, "job-id": job, "base": below, "auto-dismiss": false}
	err = vm.run("block-commit", args, nil)
	if err == nil {
		_, err = vm.waitJob(job, "ready", deadline, func() error {
			if sizeOnDisk(layer) > limit {
				return ErrNoRoom
			}
			return nil
		})
	}
	var was struct {
		Running bool `json:"running"`
	}
	if err == nil {
		err = vm.run("query-status", nil, &was)
	}
	if err != nil {
		_ = vm.cancelJob(log, job)
		return true, err
	}
	// A VM that stood still before, as one that is held after a crash of
	// its guest, stays so.
	resume := func() error {
		if !was.Running {
			return nil
		}
		return vm.resume(log)
	}
	// From the end of the job QEMU writes to the image below, and nothing
	// on disk says so until the volume path has moved. The guest stands
	// still for that time, so that both images hold the same data.
	if err := vm.run("stop", nil, nil); err != nil {
		// The guest can stand still in spite of the error.
		if cerr := vm.cancelJob(log, job); cerr != nil {
			return true, vm.end(log, fmt.Errorf("%w, %s", err, cerr))
		}
		if rerr := resume(); rerr != nil {
			return true, rerr
		}
		return true, err
	}
	jobErr := vm.run("block-job-complete", map[string]string{"device": job}, nil)
	if jobErr == nil {
		jobErr = vm.endJob(job, time.Now().Add(qmpTimeout))
	}
	// What the answers said does not count from here on, only what the VM
	// writes to once the job is gone: a job that is still there can switch
	// the VM at any moment.
	var gone error
	if jobErr != nil {
		gone = vm.cancelJob(log, job)
	}
	_, files, err = vm.drive(below)
	switch {
	case gone != nil || err != nil || len(files) == 0:
		err = fmt.Errorf("no telling what the VM writes to after the merge of %s: %v, %v, %v", layer, gone, err, jobErr)
	case files[0] != below:
		if jobErr == nil {
			jobErr = fmt.Errorf("the VM writes to %s after the merge of %s", files[0], layer)
		}
		if err := resume(); err != nil {
			return true, err
		}
		return true, jobErr
	default:
		if _, err = moveVolumePath(volumePath, below); err == nil {
			if jobErr != nil {
				log.Warnf("mergeLive(%s): done in spite of: %s", layer, jobErr)
			}
			return true, resume()
		}
	}
	// The guest must not write on with the volume path on the layer, or
	// with no telling where it writes: the next start would lose what it
	// writes from now on.
	return true, vm.end(log, err)
}
