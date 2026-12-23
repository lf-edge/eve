// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package konvert_test

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"

	"github.com/lf-edge/eve/evetest"
)

// Everything here is best-effort: it runs when an assertion is already about to
// fail, and must never turn a diagnosable failure into a second one. Each probe
// logs whatever it gets, including its error.

// probe is one diagnostic command and the label its output is filed under.
type probe struct {
	what   string
	script string
}

// runProbes logs each probe's output under label. Errors are logged, not
// raised.
func runProbes(device *evetest.EdgeDevice, label string, probes []probe) {
	runProbesWithTimeout(device, label, probes, eveShellTimeout)
}

// runProbesWithTimeout is runProbes for probes that need longer than a status
// read: a kubectl call against a cluster that is still coming up, or a scan of
// the whole log archive.
func runProbesWithTimeout(device *evetest.EdgeDevice, label string,
	probes []probe, timeout time.Duration) {
	log := evetest.Logger()
	log.Errorf("=== %s ===", label)
	for _, p := range probes {
		out, errOut, err := device.RunShellScript(p.script, timeout, 0)
		log.Errorf("[%s] %s:\n%s%s(err=%v)", label, p.what, out, errOut, err)
	}
}

// newlogCat emits every device log record newlogd has kept, for a grep to
// consume.
//
// This is the retrieval form the eve-device-logs procedure prescribes. Narrowing
// to collect/ finds almost nothing: newlogd moves a collect file into the
// gzipped queues once it passes 550000 bytes or a 300 s timer, so that directory
// is a ~5-minute window rather than a boot's worth of records. The -exec ... \;
// form runs one zcat per file, which keeps -f safe on the plaintext chunks and
// avoids an argument list that a device with tens of thousands of chunks
// overflows.
const newlogCat = `find /persist/newlog -name "dev.log.*" -exec zcat -f {} \; 2>/dev/null`

// newlogProbe builds a command running pipeline over that history. pipeline must
// not contain single quotes.
func newlogProbe(pipeline string) string {
	return `eve exec pillar sh -c '` + newlogCat + ` | ` + pipeline + `' || echo none`
}

// dumpConversionFailure captures why EVE marked the conversion failed. By the
// time this runs the device is back online on the unconverted partition, so it
// can still be asked directly -- which is the only window in which the resizer's
// own verdict is readable.
func dumpConversionFailure(device *evetest.EdgeDevice) {
	runProbes(device, "conversion FAILED", []probe{
		{"resize-failed.json", "cat /config/resize-failed.json 2>/dev/null || echo NONE"},
		{"resize flags", "echo repartition-inprogress=$(cat /config/repartition-inprogress 2>/dev/null); " +
			"echo resize-reboots=$(cat /config/resize-reboots 2>/dev/null)"},
		{"zboot status", "zboot status 2>&1 || true"},
		{"BaseOsStatus", "eve exec pillar sh -c 'cat /run/baseosmgr/BaseOsStatus/*.json 2>/dev/null' || echo NONE"},
		// The broker's log stream can stop minutes before the failure, and the
		// collect-info tarball is a separate transfer that can fail on its own,
		// so newlog is the only carrier of the device's own account that is
		// still readable here.
		{"baseos errors (newlog)", newlogProbe(
			`grep -aiE "baseosmgr|downloader|verifier" | grep -aiE "error|fail|refus" | tail -60`)},
		{"partitions", partsLsblk},
	})
}

// dumpVaultState captures whether the vault dataset is merely unmounted or has
// actually lost its content. A missing marker file cannot tell those apart, and
// they mean very different things: the first is a boot that did not unlock, the
// second is data loss.
func dumpVaultState(device *evetest.EdgeDevice) {
	runProbes(device, "vault state", []probe{
		{"vault dataset", "eve exec pillar zfs get -Hp -o property,value " +
			"type,mounted,canmount,mountpoint,used " + vaultDataset + " 2>&1 || echo none"},
		{"vault directory", "eve exec pillar ls -la /persist/vault 2>&1 || echo none"},
		{"persist datasets", "eve exec pillar zfs list -H -t all " +
			"-o name,type,mounted,used,available -r persist 2>&1 || echo none"},
		{"VaultStatus", `eve exec pillar sh -c "cat /run/vaultmgr/VaultStatus/*.json 2>/dev/null" || echo NONE`},
		{"vaultmgr errors (newlog)", newlogProbe(
			`grep -aiE "vaultmgr|zfs" | grep -aiE "error|fail|unlock|mount" | tail -60`)},
	})
}

// dumpAppNetwork snapshots what stands between the controller and the app: the
// port-forward rules, the app's own network status, and the node's addresses.
// Taken on both flavors so a working baseline can be diffed against a failure.
func dumpAppNetwork(device *evetest.EdgeDevice, label string) {
	runProbes(device, "app network: "+label, []probe{
		{"NAT port map", "eve exec pillar iptables -t nat -S 2>/dev/null | grep -aiE '2222|DNAT|to-destination' || echo none"},
		{"AppNetworkStatus", "eve exec pillar sh -c 'cat /run/zedrouter/AppNetworkStatus/*.json 2>/dev/null' || echo none"},
		{"addresses", "eve exec pillar ip -br addr 2>/dev/null || echo none"},
	})
}

// dumpClusterStorage captures the EVE-K storage stack when an app is stuck
// waiting for a volume: which stage is not ready, and what Longhorn and CDI
// think of the PVC.
func dumpClusterStorage(device *evetest.EdgeDevice) {
	runProbes(device, "EVE-K cluster storage", []probe{
		{"volumemgr", "eve exec pillar cat /run/volumemgr/VolumeMgrStatus/volumemgr.json 2>/dev/null || echo NONE"},
		{"storage classes", "eve exec kube kubectl get sc 2>&1 || true"},
		{"PVCs", "eve exec kube kubectl get pvc -A 2>&1 || true"},
		{"pods", "eve exec kube kubectl get pods -A 2>&1 || true"},
		{"longhorn volumes", "eve exec kube kubectl get volumes.longhorn.io -A 2>&1 || true"},
		{"persist usage", "df -h /persist 2>&1 || true"},
	})
}

// dumpRestoreState captures what early boot made of a damaged /persist: whether
// the backup was there to restore from, and what came back.
func dumpRestoreState(device *evetest.EdgeDevice) {
	runProbes(device, "identity restore", []probe{
		{"config backup", "ls -lR /config/backup-persist 2>&1 || echo NONE"},
		{"restore flag", "ls -l /config/repartition-inprogress 2>&1 || echo NONE"},
		{"uuid", "cat /persist/status/uuid 2>/dev/null || echo NONE"},
		{"certs", "ls -l /persist/certs 2>&1 || echo NONE"},
		{"checkpoint", "ls -l /persist/checkpoint 2>&1 || echo NONE"},
		{"onboarding", "eve exec pillar sh -c 'cat /persist/status/zedclient/OnboardingStatus/global.json 2>/dev/null' || echo NONE"},
		{"cipher status", "eve exec pillar sh -c 'cat /run/nim/CipherBlockStatus/*.json 2>/dev/null' || echo NONE"},
		{"vault status", "eve exec pillar sh -c 'cat /run/vaultmgr/VaultStatus/*.json 2>/dev/null' || echo NONE"},
		{"vault config", "cat /persist/status/vaultmgr/VaultConfig/global.json 2>/dev/null || echo NONE"},
		{"fscrypt metadata", "ls -lR /persist/.fscrypt 2>&1 || echo NONE"},
		{"vault errors (newlog)", newlogProbe(`grep -aE "vaultmgr" | grep -aiE "error|fail|fscrypt" | tail -40`)},
	})
}

// dumpPersistAccounting snapshots /persist sizing and usage plus Longhorn's own
// view of the node disk -- storageMaximum/Available/Scheduled/Reserved and the
// scheduling settings -- which is the accounting behind "no available disk for
// replica". The kube and Longhorn probes no-op on EVE-kvm and light up on EVE-K.
func dumpPersistAccounting(device *evetest.EdgeDevice, label string) {
	probes := []probe{
		{"df persist+submounts", `eve exec pillar sh -c 'df -B1 | awk "NR==1 || /persist/"' 2>/dev/null || echo none`},
		{"lsblk sizes+mounts", `eve exec pillar lsblk -b -o NAME,PARTLABEL,SIZE,FSTYPE,MOUNTPOINT 2>/dev/null || echo none`},
		{"du -d1 /persist", `eve exec pillar sh -c 'du -x -B1 -d1 /persist 2>/dev/null | sort -rn' || echo none`},
		// status: is load-bearing, not noise: the disk-level Schedulable
		// condition is what gates cluster storage, and the NODE column the next
		// probe prints stays True while a disk is unschedulable.
		{"longhorn node disk accounting", `eve exec kube kubectl -n longhorn-system get nodes.longhorn.io -o yaml 2>/dev/null | grep -aE "name:|path:|storageMaximum|storageAvailable|storageScheduled|storageReserved|allowScheduling|diskUUID|type:|status:|reason:|message:" || echo none`},
		{"longhorn node -o wide", `eve exec kube kubectl -n longhorn-system get nodes.longhorn.io -o wide 2>/dev/null || echo none`},
		{"longhorn storage settings", `eve exec kube kubectl -n longhorn-system get settings.longhorn.io -o custom-columns=NAME:.metadata.name,VALUE:.value 2>/dev/null | grep -aiE "NAME|reserved|over-provisioning|minimal-available|soft-anti-affinity" || echo none`},
		{"eve-kube-app pvc (requested sizes)", `eve exec kube kubectl -n eve-kube-app get pvc 2>/dev/null || echo none`},
	}
	// The same pre-flight the conversion runs to decide. When it declines, the
	// controller carries only the one-line reason ("persist is too full to free
	// the needed space"); the JSON carries the numbers behind it -- needed,
	// target and used bytes, the resize2fs floor estimate and the fullness
	// policy -- which is the difference between knowing that it declined and
	// knowing why.
	if disk, err := bootDiskPath(device); err == nil {
		probes = append(probes, probe{"storage-resizer check (conversion pre-flight)",
			"eve exec pillar /usr/bin/storage-resizer check --disk " + disk + " --json 2>&1 || echo none"})
	}
	runProbesWithTimeout(device, "/persist accounting: "+label, probes, time.Minute)
}

// startPersistSampler runs dumpPersistAccounting every interval so /persist and
// Longhorn's disk accounting can be watched evolving while k3s, Longhorn and CDI
// start after the conversion. Returns a stop func; call it once.
func startPersistSampler(device *evetest.EdgeDevice, interval time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		// Bounded only so a wedged run does not sample forever. The
		// cluster-storage wait alone is an hour, and at 13 samples the series
		// stopped ten minutes in, leaving the rest of every "storage never
		// became ready" failure unobserved -- the window that explains it.
		for n := 0; n < 90; n++ {
			dumpPersistAccounting(device, fmt.Sprintf("post-conversion startup sample #%d", n))
			select {
			case <-done:
				return
			case <-time.After(interval):
			}
		}
	}()
	return func() { close(done) }
}

// dumpAppPVCWedge characterizes the EVE-K app-volume wedge that leaves an app
// stuck waiting for storage: the claim and upload-pod state, what Longhorn and
// CDI made of them, and whether the recovery engaged.
func dumpAppPVCWedge(device *evetest.EdgeDevice) {
	runProbesWithTimeout(device, "EVE-K app-volume wedge", []probe{
		{"eve-kube-app pvc+pods -o wide", `eve exec kube kubectl -n eve-kube-app get pvc,pods -o wide 2>/dev/null || echo none`},
		{"describe pvc", `eve exec kube kubectl -n eve-kube-app describe pvc 2>/dev/null || echo none`},
		{"describe pods", `eve exec kube kubectl -n eve-kube-app describe pods 2>/dev/null || echo none`},
		{"longhorn volumes", `eve exec kube kubectl get volumes.longhorn.io -A -o wide 2>/dev/null || echo none`},
		{"volumeattachments", `eve exec kube kubectl get volumeattachments 2>/dev/null || echo none`},
		{"csi-provisioner log", `eve exec kube kubectl -n longhorn-system logs deployment/csi-provisioner -c csi-provisioner --tail=250 2>/dev/null || echo none`},
		{"longhorn-manager log", `eve exec kube kubectl -n longhorn-system logs -l app=longhorn-manager -c longhorn-manager --tail=250 --prefix 2>/dev/null || echo none`},
		{"longhorn StorageClass", `eve exec kube kubectl get sc longhorn -o yaml 2>/dev/null || echo none`},
		{"longhorn version", `eve exec kube kubectl -n longhorn-system get ds longhorn-manager -o wide 2>/dev/null || echo none`},
		{"CDI controller log", `eve exec kube kubectl -n cdi logs deployment/cdi-deployment --tail=60 2>/dev/null || echo none`},
		// The upload SERVER, not the controller: this is the process that
		// receives the transfer, and the one observed Ready and idle while the
		// upload never completes. --previous as well as the live log, because a
		// pod that reported Succeeded is gone by the time this runs and its own
		// account of the transfer would be lost with it.
		{"CDI upload-server pod log", `eve exec kube kubectl -n eve-kube-app logs -l cdi.kubevirt.io=cdi-upload-server --tail=120 --prefix 2>/dev/null; eve exec kube kubectl -n eve-kube-app logs -l cdi.kubevirt.io=cdi-upload-server --tail=120 --prefix --previous 2>/dev/null; echo "--- end upload-server logs"`},
		// Warning events outlive the pods that caused them, so an attach
		// failure still shows up after the upload pod has terminated. The
		// observed end state is a Bound claim whose Longhorn volume is
		// detached, which no pod-scoped probe explains.
		{"eve-kube-app warning events", `eve exec kube kubectl -n eve-kube-app get events --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -40 || echo none`},
		{"longhorn-system warning events", `eve exec kube kubectl -n longhorn-system get events --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -30 || echo none`},
		// How far the transfer got: stuck at 0% means it never started
		// (proxy/route), stuck partway means it began and stalled.
		{"CDI upload progress annotations", `eve exec kube kubectl -n eve-kube-app get pvc -o custom-columns=NAME:.metadata.name,PHASE:.status.phase,PROGRESS:'.metadata.annotations.cdi\.kubevirt\.io/storage\.pod\.progress',PODPHASE:'.metadata.annotations.cdi\.kubevirt\.io/storage\.pod\.phase',RUNNING:'.metadata.annotations.cdi\.kubevirt\.io/storage\.condition\.running' 2>/dev/null || echo none`},
		{"longhorn volume detail", `eve exec kube kubectl -n longhorn-system get volumes.longhorn.io -o custom-columns=NAME:.metadata.name,STATE:.status.state,ROBUST:.status.robustness,NODE:.status.currentNodeID,SIZE:.spec.size 2>/dev/null || echo none`},
		// A wedged import re-drives the rollout for tens of minutes, so a short
		// window comes back full of retry noise and crowds out the one line that
		// says whether the recovery below ran -- and an absent line then cannot
		// be told from a truncated one.
		{"volumemgr rollout (newlog)", newlogProbe(`grep -aiE "RolloutDiskToPVC|retryFailedClusterVolumeCreate|terminating:true|local-path" | tail -200`)},
		{"PVC recovery actions taken", newlogProbe(`grep -aiE "deleted wedged scratch PVC|could not delete wedged scratch|deleted wedged target PVC" | tail -40`)},
		{"kubevirt vmi -A", `eve exec kube kubectl get vmi -A -o wide 2>/dev/null || echo none`},
		// A KubeVirt CR that never goes Available blocks every VMI. Its
		// condition messages can embed a whole CRD dump, hence the cut.
		{"KubeVirt CR conditions", `eve exec kube kubectl -n kubevirt get kubevirt -o jsonpath='{range .items[*]}phase={.status.phase}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason} {.lastTransitionTime}: {.message}{"\n"}{end}{end}' 2>/dev/null | cut -c1-400 || echo none`},
		{"kubevirt pods", `eve exec kube kubectl -n kubevirt get pods -o wide 2>/dev/null || echo none`},
		{"kubevirt warning events", `eve exec kube kubectl -n kubevirt get events --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -30 || echo none`},
		{"virt-operator log", `eve exec kube kubectl -n kubevirt logs -l kubevirt.io=virt-operator --tail=20 --prefix 2>/dev/null | cut -c1-400 || echo none`},
		// A kube-apiserver watch cache that stops advancing hides objects
		// created after it froze, so virt-operator retries a CRD create that
		// fails with "already exists" indefinitely.
		{"k3s apiserver cache errors", `eve exec pillar sh -c 'grep -aE "Too large resource version|Cache consistency check|required revision has been compacted" /persist/kubelog/k3s.log | tail -20' || echo none`},
	}, 90*time.Second)
}

// dumpVolumeErrors logs every non-empty Error volumemgr is reporting for a
// volume or a content tree, which names why a volume stuck where its state alone
// does not.
func dumpVolumeErrors(device *evetest.EdgeDevice) {
	runProbes(device, "volume and content-tree errors", []probe{
		{"VolumeStatus/ContentTreeStatus Error", `eve exec pillar sh -c 'cat /run/volumemgr/VolumeStatus/*.json /run/volumemgr/ContentTreeStatus/*.json 2>/dev/null' | grep -oE '"Error":"[^"]+"' || echo none`},
	})
}

// dumpResizeEvidence records whether the offline resize was actually interrupted,
// which is the premise of the app-volume test and is otherwise invisible: a clean
// conversion and a fault-injected one that happened to converge look identical
// from the harness side.
//
// The resize attempt counter on the CONFIG partition is not usable for this:
// storage-resize.sh deletes it on the success path, so once the conversion has
// finished it always reads empty regardless of how many attempts it took. The
// durable evidence is what EVE recorded about why it rebooted -- a watchdog reset
// is reported as its own boot reason -- plus whatever the resizer left in the log.
func dumpResizeEvidence(device *evetest.EdgeDevice) {
	runProbesWithTimeout(device, "offline-resize fault evidence", []probe{
		{"boot / reboot reasons", `for f in /persist/boot-reason /persist/reboot-reason /persist/status/boot-reason /persist/status/reboot-reason /persist/log/reboot-reason.log; do [ -f "$f" ] && { echo "--- $f"; cat "$f"; }; done 2>/dev/null || echo NONE`},
		{"watchdog boot reason in logs", newlogProbe(`grep -ahoE "BootReason[A-Za-z]+" | sort | uniq -c | sort -rn | head`)},
		{"resize-failed.json", `cat /config/resize-failed.json 2>/dev/null || echo NONE`},
		{"watchdog device", `[ -c /dev/watchdog ] && echo PRESENT || echo MISSING; wdctl /dev/watchdog 2>&1 | head -8`},
		{"resizer/watchdog log lines", newlogProbe(`grep -ahiE "run-watchdog|storage-resizer|resize did not converge|watchdog" | tail -30`)},
	}, time.Minute)
}

// dumpLostFound records what an e2fsck repair moved into /persist/lost+found --
// inode numbers, sizes, modes and the space held.
//
// Each interrupted shrink reboots the device and storage-init fscks /persist
// again, so a structural repair there is a candidate cause of damage to a volume
// under test. The serial console reports such a repair only as inode numbers, and
// by the time the console is read the device is gone, so this is the one reading
// that ties those numbers to a size and a mode. Nothing reclaims the space
// either, which is why the total is worth a line of its own. Taken before and
// after the conversion, so residue can be attributed to it.
func dumpLostFound(device *evetest.EdgeDevice, when string) {
	// du before ls: on a repair that reconnected a large subtree the listing is
	// long, and the total is the number worth having even if it is truncated.
	// ls -i because the console names what e2fsck reconnected only by inode
	// number, and nothing on the device resolves those afterwards.
	const script = `set -u
echo "--- total"
du -sh /persist/lost+found 2>/dev/null || echo NONE
echo "--- per-entry (largest first)"
du -sh /persist/lost+found/* 2>/dev/null | sort -rh | head -20 || true
echo "--- ls -li"
ls -li /persist/lost+found 2>/dev/null | head -40 || true
`
	log := evetest.Logger()
	out, err := runEVEScript(device, script, 90*time.Second)
	if err != nil {
		log.Infof("[lost+found:%s] capture failed: %v\n%s", when, err, strings.TrimSpace(out))
		return
	}
	log.Infof("[lost+found:%s]\n%s", when, strings.TrimSpace(out))
}

// dumpVolumeManifest reports whether the post-resize volume-manifest check ran
// and what it concluded -- whether it found the pre-shrink hashes, judged any
// volume torn, and removed it. This is what separates "the shrink left the volume
// alone" from "the detector cleaned up after it".
func dumpVolumeManifest(device *evetest.EdgeDevice) {
	runProbesWithTimeout(device, "volume manifest (post-resize detect+recreate)", []probe{
		{"manifest files on /persist", `eve exec pillar sh -c 'ls -l /persist/vault/volumes/.sha256 /persist/clear/volumes/.sha256 2>&1'`},
		{"volmanifest / recreate signatures (newlog)", newlogProbe(`grep -ahiE "volmanifest|recreateCorruptVolumes|verifyVolumes|torn by the resize" | tail -40`)},
		{"app volume files", `eve exec pillar sh -c 'ls -l /persist/vault/volumes /persist/clear/volumes 2>&1'`},
	}, time.Minute)
}

// logPartitionState records what EVE reports for each base image, so a run that
// did not commit its target, or reverted it, is visible after the fact.
func logPartitionState(device *evetest.EdgeDevice) {
	log := evetest.Logger()
	info := device.GetDeviceInfo()
	if info == nil {
		log.Errorf("[partition-state] no device info")
		return
	}
	for _, sw := range info.GetSwList() {
		log.Errorf("[partition-state] %s partition=%s status=%s %s",
			sw.GetShortVersion(), sw.GetPartitionState(), sw.GetUserStatus(),
			sw.GetSubStatusStr())
	}
}

// consoleAlarms are the console lines that call for evidence even from a
// passing run: EVE's watchdog(8) reporting a reset (pkg/watchdog/
// watchdog-report.sh), and e2fsck repairs that are structural rather than
// free-count bookkeeping. The fsck set is the soak report's FSCK_SERIOUS.
var consoleAlarms = []struct {
	name string
	rx   *regexp.Regexp
}{
	{"eve-watchdog", regexp.MustCompile(`Watchdog report for \S+ EVE version`)},
	{"fsck-lost+found", regexp.MustCompile(`Connect to /lost\+found\? yes|MOVED TO /?lost\+found`)},
	{"fsck-cleared", regexp.MustCompile(`Clear\? yes|\bCLEARED\.`)},
	{"fsck-unattached-inode", regexp.MustCompile(`Unattached (?:zero-length )?inode`)},
	{"fsck-unconnected-dir", regexp.MustCompile(`Unconnected directory`)},
	{"fsck-multiply-claimed", regexp.MustCompile(`(?m)^\s*Multiply-claimed block\(s\) in inode \d+:`)},
	{"fsck-ref-count", regexp.MustCompile(`ref count is`)},
	{"fsck-unexpected-inconsistency", regexp.MustCompile(`UNEXPECTED INCONSISTENCY`)},
	{"fsck-zero-dtime", regexp.MustCompile(`zero dtime`)},
	{"fsck-illegal-block", regexp.MustCompile(`Illegal (block|indirect block) #`)},
}

// captureOnConsoleAlarm dumps the device's watchdog and reboot records when the
// console shows a consoleAlarms line, so a passing run keeps the evidence a
// failing one would get from collect-info. It logs a [CAPTURE] line naming the
// alarms, which tells the soak driver to keep the run's artifacts.
func captureOnConsoleAlarm(device *evetest.EdgeDevice) {
	log := evetest.Logger()
	console, err := device.ConsoleOutput()
	if err != nil {
		log.Warnf("console alarm check: console unavailable (%v)", err)
		return
	}
	var hit []string
	for _, a := range consoleAlarms {
		if a.rx.MatchString(console) {
			hit = append(hit, a.name)
		}
	}
	if len(hit) == 0 {
		return
	}
	log.Warnf("[CAPTURE] alarms=%s", strings.Join(hit, ","))
	runProbes(device, "console alarm", []probe{
		{"reboot-reason", "cat /persist/reboot-reason /persist/boot-reason 2>/dev/null || echo NONE"},
		{"reboot-reason.log", "tail -40 /persist/log/reboot-reason.log 2>/dev/null || echo NONE"},
		{"watchdog.log", "tail -200 /persist/log/watchdog.log 2>/dev/null || echo NONE"},
		{"oom (dmesg)", "dmesg | grep -iE 'out of memory|oom-kill|killed process' | tail -20 || true"},
		{"storage-init fsck (newlog)", newlogProbe(`grep -a "storage-init" | grep -aiE "fsck|e2fsck|lost\+found|recreat" | tail -60`)},
	})
}

// logConversionStates logs each change of the device's reported state and of
// the sub-status of its base-OS images as
// `[CONVERT-STATE] <state> <partition>=<substatus>...` until the returned stop
// is called, so a hung or slow conversion shows which stage it reached.
func logConversionStates(device *evetest.EdgeDevice) (stop func()) {
	stopWatch := watchConversionStates(device)
	return func() { stopWatch() }
}

// conversionObservation is one distinct report of the device's state together
// with the non-zero sub-status of each of its base-OS images.
type conversionObservation struct {
	state eveinfo.ZDeviceState
	subs  []eveinfo.BaseOsSubStatus
}

// watchConversionStates is logConversionStates that also records what it logs.
// The returned stop ends the watch and returns the distinct reports seen, in
// order.
func watchConversionStates(device *evetest.EdgeDevice) (stop func() []conversionObservation) {
	updates, unsubscribe := device.WatchDeviceInfo()
	done := make(chan struct{})
	var seen []conversionObservation
	go func() {
		defer close(done)
		var last string
		for info := range updates {
			obs := conversionObservation{state: info.GetState()}
			cur := obs.state.String()
			for _, sw := range info.GetSwList() {
				if sw.GetSubStatus() != 0 {
					obs.subs = append(obs.subs, sw.GetSubStatus())
					cur += fmt.Sprintf(" %s=%s", sw.GetPartitionLabel(), sw.GetSubStatus())
				}
			}
			if cur != last {
				evetest.Logger().Infof("[CONVERT-STATE] %s", cur)
				seen = append(seen, obs)
				last = cur
			}
		}
	}()
	return func() []conversionObservation {
		unsubscribe()
		<-done
		return seen
	}
}

// Sub-status values the conversion reports for the image being installed
// (eve-api BaseOsSubStatus). This module's pinned eve-api predates them, so
// they are numeric here.
const (
	subStatusConvertInstalling        eveinfo.BaseOsSubStatus = 9
	subStatusConvertRebootingToTarget eveinfo.BaseOsSubStatus = 10
)

// assertConversionPhases asserts that seen shows the controller a conversion in
// progress: ZDEVICE_STATE_CONVERTING with the installing sub-status, then with
// the rebooting-to-target sub-status, then ZDEVICE_STATE_ONLINE again. It checks
// the order and not adjacency, and not the resize-boot phase, which a reboot can
// hide from the controller.
func assertConversionPhases(t Gomega, seen []conversionObservation) {
	find := func(from int, sub eveinfo.BaseOsSubStatus) int {
		for i := from; i < len(seen); i++ {
			if seen[i].state != eveinfo.ZDeviceState_ZDEVICE_STATE_CONVERTING {
				continue
			}
			for _, s := range seen[i].subs {
				if s == sub {
					return i
				}
			}
		}
		return -1
	}
	installing := find(0, subStatusConvertInstalling)
	t.Expect(installing).To(BeNumerically(">=", 0),
		"no CONVERTING report carried the installing sub-status; saw %v", seen)
	rebooting := find(installing+1, subStatusConvertRebootingToTarget)
	t.Expect(rebooting).To(BeNumerically(">", installing),
		"no CONVERTING report carried the rebooting-to-target sub-status after the installing one; saw %v", seen)
	online := false
	for _, o := range seen[rebooting+1:] {
		if o.state == eveinfo.ZDeviceState_ZDEVICE_STATE_ONLINE {
			online = true
		}
	}
	t.Expect(online).To(BeTrue(),
		"the device did not report ONLINE after the conversion phases; saw %v", seen)
}

// dumpNewlogInventory records what /persist/newlog holds, for a failure that
// rests on records being absent from it. It separates newlogd writing nothing
// from records written and then lost, and both from a scan that missed them:
// the per-directory counts and newest names (dev.log.<epoch-ms>.gz) date the
// last chunk each queue received, and the total is what the scan read.
func dumpNewlogInventory(device *evetest.EdgeDevice) {
	logDeviceClock(device, "newlog inventory")
	runProbes(device, "newlog inventory", []probe{
		{"chunks per directory", `eve exec pillar sh -c "for d in collect keepSentQueue devUpload appUpload failedUpload panicStacks; do echo \$d n=\$(ls /persist/newlog/\$d 2>/dev/null | wc -l) newest: \$(ls /persist/newlog/\$d 2>/dev/null | sort | tail -3 | xargs); done" || echo none`},
		{"chunks the scan reads", `eve exec pillar sh -c "find /persist/newlog -name \"dev.log.*\" | wc -l" || echo none`},
		{"collect", "eve exec pillar ls -la /persist/newlog/collect 2>&1 || echo none"},
		{"newlog space", "eve exec pillar sh -c \"df -k /persist; du -sk /persist/newlog\" 2>&1 || echo none"},
		{"newlogd process", "ps -o pid,etime,args 2>/dev/null | grep '[n]ewlogd' || ps | grep '[n]ewlogd' || echo NOT RUNNING"},
		{"reboot-reason.log", "eve exec pillar tail -20 /persist/log/reboot-reason.log 2>&1 || echo none"},
	})
}

// logDeviceClock logs the device's clock against the host's and the boot time
// the device last reported, and returns the device's time (zero when it cannot
// be read). A guest frozen across a host suspend resumes with a stale clock,
// which would misplace every record it then writes; the skew shows whether that
// happened.
func logDeviceClock(device *evetest.EdgeDevice, label string) time.Time {
	log := evetest.Logger()
	out, err := runEVE(device, "date +%s")
	host := time.Now()
	var boot string
	if ts := device.GetDeviceInfo().GetBootTime(); ts != nil {
		boot = ts.AsTime().UTC().Format(time.RFC3339)
	}
	secs, perr := strconv.ParseInt(strings.TrimSpace(lastLine(out)), 10, 64)
	if err != nil || perr != nil {
		log.Warnf("[CLOCK] %s: device clock unreadable (out=%q err=%v), host=%s boot=%s",
			label, out, err, host.UTC().Format(time.RFC3339), boot)
		return time.Time{}
	}
	dev := time.Unix(secs, 0)
	log.Infof("[CLOCK] %s: device=%s host=%s skew=%s boot=%s restartCounter=%d",
		label, dev.UTC().Format(time.RFC3339), host.UTC().Format(time.RFC3339),
		dev.Sub(host).Round(time.Second), boot, device.GetDeviceInfo().GetRestartCounter())
	return dev
}

// lastLine returns the last non-empty line of out.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return lines[len(lines)-1]
}

// stalledConfigFetchAfter is how long after the device answers SSH the probes of
// probeStalledConfigFetch wait for a successful config fetch. It must leave the
// probes time to finish inside the harness's 2-minute config wait
// (deviceApplyConfigTimeout), because the device is torn down once that fails.
const stalledConfigFetchAfter = 75 * time.Second

// zedAgentStatusFile is zedagent's ZedAgentStatus publication. ConfigGetStatus 1
// is types.ConfigGetSuccess.
const zedAgentStatusFile = "/run/zedagent/ZedAgentStatus/zedagent.json"

// probeStalledConfigFetch records why the device has not fetched its config
// when it has not done so stalledConfigFetchAfter from now. Run it alongside a
// config round trip that would otherwise fail with nothing but a timeout: the
// device has connected to the controller, yet zedagent never asks for config.
// Returns a stop func; call it once the round trip returns.
func probeStalledConfigFetch(device *evetest.EdgeDevice) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
			return
		case <-time.After(stalledConfigFetchAfter):
		}
		out, _ := runEVE(device, "cat "+zedAgentStatusFile+" 2>/dev/null")
		if strings.Contains(out, `"ConfigGetStatus":1`) {
			return
		}
		runProbes(device, "config fetch stalled", []probe{
			{"ZedAgentStatus", "cat " + zedAgentStatusFile + " 2>&1 || echo NONE"},
			{"pressure", "cat /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory 2>&1; free -m"},
			{"uninterruptible tasks", `for p in /proc/[0-9]*; do ` +
				`[ "$(awk '/^State:/ {print $2}' $p/status 2>/dev/null)" = D ] && ` +
				`echo "${p#/proc/} $(cat $p/comm) $(cat $p/wchan)"; done; echo end`},
			// Prints the stacks of every blocked task to the kernel log, and
			// so to the kept console, without waiting for the hung-task
			// detector.
			{"blocked task stacks (sysrq-w)", "echo w > /proc/sysrq-trigger && dmesg | tail -150"},
			{"persist mounts", "grep -w /persist /proc/mounts; echo pillar:; " +
				"eve exec pillar grep -w /persist /proc/mounts"},
			{"persist datasets", "eve exec pillar zfs list -H -o name,mounted,mountpoint,used " +
				"-r persist 2>&1 || echo none"},
			{"zpool health", "eve exec pillar zpool status -x 2>&1 || echo none"},
			{"persist writable", "eve exec pillar sh -c 'f=/persist/.evetest-probe; " +
				"echo x > $f && sync && rm -f $f && echo writable' 2>&1"},
			{"checkpoint", "ls -la /persist/checkpoint 2>&1 || echo NONE"},
			// zedagent waits in waitUntilOnboarded until zedclient
			// publishes a device UUID here.
			{"OnboardingStatus", "eve exec pillar sh -c 'ls -la /persist/status/zedclient/OnboardingStatus; " +
				"cat /persist/status/zedclient/OnboardingStatus/*.json' 2>&1 || echo NONE"},
			{"controller reachability", `eve exec pillar sh -c 'echo server=$(cat /config/server); ` +
				`curl -sS -m 10 -o /dev/null -w "http=%{http_code}\n" ` +
				`--cacert /config/root-certificate.pem ` +
				`https://$(cat /config/server)/api/v2/edgedevice/ping' 2>&1`},
			// device-steps.sh runs zedclient only after the device cert,
			// the server wait and tpmmgr createCerts; its progress lines
			// are logged as pillar.out.
			{"device-steps (newlog)", newlogProbe(`grep -a pillar.out | tail -40`)},
			{"onboarding processes", "ps -o pid,etime,args 2>/dev/null | " +
				"grep -E '[d]evice-steps|[t]pmmgr|/opt/zededa/bin/[c]lient' || echo none"},
			{"device cert", "ls -la /config/device.cert.pem /config/device.key.pem " +
				"/persist/certs 2>&1"},
			// zedclient registers only once nim's DPC state is usable,
			// and it logs under its zedbox entrypoint name, client.
			{"DeviceNetworkStatus state", `eve exec pillar sh -c 'grep -o "\"State\":[0-9]*" ` +
				`/run/nim/DeviceNetworkStatus/*.json' 2>&1 || echo NONE`},
			{"client (newlog)", newlogProbe(`grep -a "\"source\":\"client\"" | tail -60`)},
			{"zedagent (newlog)", newlogProbe(`grep -a zedagent | tail -40`)},
			// zedbox's stderr is logged as source pillar. A runtime fatal
			// error leaves no panicStacks file, and the watchdog reboot
			// that follows is the only other trace.
			{"zedbox crash (newlog)", newlogProbe(`grep -a "\"source\":\"pillar\"," | ` +
				`grep -a -A40 -E "fatal error|panic:|SIG[A-Z]+: |\[running\]" | head -150`)},
		})
	}()
	return func() { close(done) }
}

// unscheduledPodPoll is how often probeUnscheduledAppPod lists the app pods. A
// pod seen unscheduled on two consecutive polls has waited at least this long,
// where a healthy one is placed within seconds of being created.
const unscheduledPodPoll = time.Minute

// unscheduledPodCaptures bounds the captures of one wait, taken
// unscheduledPodRecapture apart so that labels changing while the pod stays
// pending show up as a difference between them.
const (
	unscheduledPodCaptures  = 3
	unscheduledPodRecapture = 10 * time.Minute
)

// unscheduledAppPods lists the app pods kube-scheduler has not placed, one name
// per line.
const unscheduledAppPods = `eve exec kube kubectl -n eve-kube-app get pods --no-headers ` +
	`-o custom-columns=NAME:.metadata.name,NODE:.spec.nodeName 2>/dev/null ` +
	`| awk '$2 == "<none>" {print $1}'`

// probeUnscheduledAppPod records the node as kube-scheduler matches it against
// an app pod that stays unscheduled. A pod refused with "didn't match Pod's node
// affinity/selector" stays Pending with nothing in EVE to recover it, and the
// node can carry every selector label by the time a failure-time collect-info
// runs, so the labels have to be read while the pod is still waiting. Returns a
// stop func; call it once.
func probeUnscheduledAppPod(device *evetest.EdgeDevice) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var seen map[string]bool
		var lastCapture time.Time
		for captures := 0; captures < unscheduledPodCaptures; {
			select {
			case <-done:
				return
			case <-time.After(unscheduledPodPoll):
			}
			out, err := runEVE(device, unscheduledAppPods)
			if err != nil {
				continue
			}
			now := map[string]bool{}
			var pod string
			for _, name := range strings.Fields(out) {
				now[name] = true
				if seen[name] && pod == "" {
					pod = name
				}
			}
			seen = now
			if pod == "" || time.Since(lastCapture) < unscheduledPodRecapture {
				continue
			}
			lastCapture = time.Now()
			captures++
			logDeviceClock(device, "unscheduled app pod")
			runProbesWithTimeout(device, fmt.Sprintf("unscheduled app pod %s, capture %d", pod, captures), []probe{
				{"node labels", "eve exec kube kubectl get nodes -o wide --show-labels 2>&1 || echo none"},
				{"node with managedFields", "eve exec kube kubectl get nodes -o yaml --show-managed-fields 2>&1 || echo none"},
				{"pod nodeSelector and affinity", "eve exec kube kubectl -n eve-kube-app get pod " + pod +
					` -o jsonpath='{.spec.nodeSelector}{"\n"}{.spec.affinity}{"\n"}' 2>&1 || echo none`},
				{"describe pod", "eve exec kube kubectl -n eve-kube-app describe pod " + pod + " 2>&1 || echo none"},
				{"FailedScheduling events", "eve exec kube kubectl get events -A --field-selector reason=FailedScheduling 2>&1 || echo none"},
				{"virt-handler log", "eve exec kube kubectl -n kubevirt logs -l kubevirt.io=virt-handler --tail=150 2>&1 || echo none"},
			}, time.Minute)
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}
