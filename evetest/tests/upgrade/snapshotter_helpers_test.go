// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	uuid "github.com/satori/go.uuid"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Helpers observing the k3s node's containerd snapshotter stores and the
// free space they compete for. Used by TestSnapshotterUpgrade; kept out of
// the test file so that file carries only the test itself.

const (
	// containerdSnapshotRoot is containerd's root from
	// pkg/kube/config-k3s.toml. Snapshotter stores live directly under it,
	// one directory per snapshotter.
	containerdSnapshotRoot = "/persist/vault/containerd"

	overlayfsSnapshotter = "overlayfs"
	erofsSnapshotter     = "erofs"

	// ballastPath is the file used to consume free space on /persist. Kept
	// outside /persist/vault so it cannot be mistaken for containerd state
	// by anything walking the vault.
	ballastPath = "/persist/evetest-snapshotter-ballast"

	// shellTimeout bounds every inspection command. These are all cheap
	// reads except the du walks, which cross a few thousand directories.
	shellTimeout = 120 * time.Second

	// The app fixture: a container that stays alive in both a VM and a pod.
	loggerCtrImage = "lfedge/evetest-logger-ctr"
	loggerCtrTag   = "1.0"

	// Emitted every few seconds by loggerCtrImage's init.sh.
	loggerHeartbeatRE = `evetest-logger-ctr: heartbeat [0-9]+`

	// ctrUserAddress is the user containerd's socket, the one holding the
	// Kubernetes images. A bare ctr talks to the system containerd, which
	// holds none of them.
	ctrUserAddress = "/run/containerd-user/containerd.sock"

	// k8sNamespace is the containerd namespace CRI and pillar's EVE-k app
	// images live in. evetest cannot import kube-init's module, so the
	// constants below repeat its values.
	k8sNamespace = "k8s.io"
	// eveUserAppsNamespace is where pre-EROFS releases kept app images.
	eveUserAppsNamespace = "eve-user-apps"

	// payloadLabelFilter selects the records kube-init registers from the
	// payload (register.go payloadLabel).
	payloadLabelFilter = `labels."eve.lfedge.org/kube-images"==payload`
	// eveDownloadedFilter selects the records pillar creates for apps.
	eveDownloadedFilter = `labels."eve-downloaded"==true`
	// pinnedFilter selects the records CRI reports as pinned.
	pinnedFilter = `labels."io.cri-containerd.pinned"==pinned`

	// externalBootImage is images.ExternalBootImageName in kube-init.
	externalBootImage = "docker.io/lfedge/eve-external-boot-image"
	// payloadCatalog is the payload's list of real image refs, bound into
	// the kube container (images.catalogInLayout).
	payloadCatalog = "/images/upstream-images.list"

	// imageGCFreePercent is the share of /persist left free after staging,
	// to stay off the 85% usage line where kubelet of the old release
	// starts image GC (that is its behaviour, not what the variant tests).
	imageGCFreePercent = 15
	// stagedRootfsReserve covers the two copies staging an update keeps on
	// /persist, the download and pillar's ingest into the user containerd,
	// each 2 GiB for the measured 1,992,515,584-byte EVE-K rootfs.
	stagedRootfsReserve = 2 * (2 << 30)
	// stagedRootfsMargin is slack on top of the two copies.
	stagedRootfsMargin = 1 << 30

	// emptyStoreSlack bounds what a snapshotter store with no snapshot
	// occupies: its metadata.db and directories. A converted layer is
	// counted as a snapshot whatever its size.
	emptyStoreSlack = 1 << 20
)

// systemNamespaces are the namespaces whose pods must all be Ready once the
// cluster is back.
var systemNamespaces = []string{"kube-system", "kubevirt", "cdi", "longhorn-system"}

// diskPressureReasons are the event reasons of a node on which kubelet is
// evicting pods, or failing to free disk space, for lack of disk.
var diskPressureReasons = []string{
	"Evicted", "EvictionThresholdMet", "FreeDiskSpaceFailed", "ImageGCFailed",
}

// harmlessImageGCMessage: kubelet's image GC at start, before it has measured the image filesystem.
const harmlessImageGCMessage = "invalid capacity 0 on image filesystem"

// snapshotterStoreDir returns the on-device path of one snapshotter's store.
func snapshotterStoreDir(snapshotter string) string {
	return fmt.Sprintf("%s/io.containerd.snapshotter.v1.%s",
		containerdSnapshotRoot, snapshotter)
}

// snapshotterUsage reports the allocated size in bytes and the number of
// snapshots held by one containerd snapshotter on the device. A snapshotter
// that has never been used reports (0, 0) rather than an error, so a caller
// can compare populations across an upgrade without special-casing.
//
// du is given -x deliberately: an erofs snapshot directory contains fs/, the
// mountpoint where that layer's image is mounted, so a du that crosses into
// it counts both the compressed image and its decompressed contents and
// roughly doubles the figure. -x keeps the walk on /persist.
//
// containerd runs in the kube container, and so does its state, so these run
// under "eve exec kube" rather than the host shell.
func snapshotterUsage(
	device *evetest.EdgeDevice, snapshotter string) (bytes uint64, count int, err error) {
	dir := snapshotterStoreDir(snapshotter)
	script := fmt.Sprintf(
		`eve exec kube sh -c '`+
			`if [ -d %[1]s ]; then du -sxk %[1]s | cut -f1; else echo 0; fi; `+
			`if [ -d %[1]s/snapshots ]; then ls %[1]s/snapshots | wc -l; else echo 0; fi'`,
		dir)
	stdout, _, err := device.RunShellScript(script, shellTimeout, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("reading %s usage: %w", snapshotter, err)
	}
	fields := strings.Fields(stdout)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf(
			"unexpected output reading %s usage: %q", snapshotter, stdout)
	}
	kb, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parsing %s size %q: %w", snapshotter, fields[0], err)
	}
	count, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, fmt.Errorf("parsing %s count %q: %w", snapshotter, fields[1], err)
	}
	return kb * 1024, count, nil
}

// committedSnapshots counts the committed snapshots one snapshotter holds in
// k8s.io and eve-user-apps, the namespaces image layers are unpacked in: the
// image layers themselves, without the containers' writable layers.
func committedSnapshots(device *evetest.EdgeDevice, snapshotter string) (int, error) {
	stdout, _, err := device.RunShellScript(fmt.Sprintf(
		`eve exec kube sh -c 'set -e; for ns in %s %s; do `+
			`ctr --address %s -n $ns snapshots --snapshotter %s ls; done'`,
		k8sNamespace, eveUserAppsNamespace, ctrUserAddress, snapshotter),
		shellTimeout, 0)
	if err != nil {
		return 0, fmt.Errorf("listing %s snapshots: %w", snapshotter, err)
	}
	return countCommitted(stdout), nil
}

// countCommitted counts the lines of `ctr snapshots ls` output whose KIND,
// the last column, is Committed.
func countCommitted(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[len(fields)-1] == "Committed" {
			n++
		}
	}
	return n
}

// persistSpace reports free and total bytes on /persist, which is where both
// snapshotter stores live and therefore the resource a conversion competes
// for.
func persistSpace(device *evetest.EdgeDevice) (free, total uint64, err error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube df -k /persist | tail -1 | awk '{print $2, $4}'`,
		shellTimeout, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("reading /persist space: %w", err)
	}
	fields := strings.Fields(stdout)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("unexpected df output: %q", stdout)
	}
	totalKB, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parsing total %q: %w", fields[0], err)
	}
	freeKB, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parsing free %q: %w", fields[1], err)
	}
	return freeKB * 1024, totalKB * 1024, nil
}

// k3sOwnBytes reports the bytes k3s itself keeps on /persist: its binaries
// and the data directories each k3s version unpacks its containerd and runc
// into, for the kube container and the witness. An upgrade to a release
// with another k3s adds a data directory (k3s keeps the previous one) and,
// from a release without the witness, the witness's own; neither has
// anything to do with the images on the node.
func k3sOwnBytes(device *evetest.EdgeDevice) (uint64, error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube sh -c 'cd /persist/vault && `+
			`du -sk $(for p in kube/rancher/k3s/data kube/k3s/bin witness k3s-shared; `+
			`do [ -e "$p" ] && echo "$p"; done) /dev/null | awk "{s+=\$1} END {print s+0}"'`,
		shellTimeout, 0)
	if err != nil {
		return 0, fmt.Errorf("reading k3s's own space: %w", err)
	}
	kb, err := strconv.ParseUint(strings.TrimSpace(stdout), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing du output %q: %w", stdout, err)
	}
	return kb * 1024, nil
}

// fillPersist consumes free space on /persist so that only leaveFree bytes
// remain, and reports how many bytes it claimed.
//
// fallocate rather than dd: it reserves the extent without writing it, so a
// multi-gigabyte squeeze is instant instead of disk-bound. The test only
// needs the space to be unavailable, not to contain anything.
func fillPersist(device *evetest.EdgeDevice, leaveFree uint64) (claimed uint64, err error) {
	free, _, err := persistSpace(device)
	if err != nil {
		return 0, err
	}
	if free <= leaveFree {
		return 0, fmt.Errorf(
			"/persist already has only %d bytes free, wanted to leave %d",
			free, leaveFree)
	}
	claimed = free - leaveFree
	_, _, err = device.RunShellScript(
		fmt.Sprintf("eve exec kube fallocate -l %d %s", claimed, ballastPath),
		shellTimeout, 0)
	if err != nil {
		return 0, fmt.Errorf("allocating %d-byte ballast: %w", claimed, err)
	}
	return claimed, nil
}

// removeBallast frees whatever fillPersist claimed. Safe to call when no
// ballast exists, so it can be deferred unconditionally.
func removeBallast(device *evetest.EdgeDevice) error {
	_, _, err := device.RunShellScript(
		fmt.Sprintf("eve exec kube rm -f %s", ballastPath), shellTimeout, 0)
	if err != nil {
		return fmt.Errorf("removing ballast: %w", err)
	}
	return nil
}

// nodeConditionSet reports whether the single node in the cluster info has
// the given condition set. It returns false for a nil or multi-node info so
// it can be used directly as an Eventually predicate.
func nodeConditionSet(
	info *eveinfo.ZInfoKubeCluster, want eveinfo.KubeNodeConditionType) bool {
	if info == nil || len(info.Nodes) != 1 {
		return false
	}
	for _, cond := range info.Nodes[0].GetConditions() {
		if cond.GetType() == want {
			return cond.GetSet()
		}
	}
	return false
}

// k3sNodeIsReady reports whether the single-node cluster is fully up:
// the node is Ready and storage is healthy. Shared by TestEVEUpgrade and
// TestSnapshotterUpgrade.
func k3sNodeIsReady(info *eveinfo.ZInfoKubeCluster) bool {
	if info == nil || len(info.Nodes) != 1 {
		return false
	}
	if info.Storage.Health != eveinfo.ServiceStatus_SERVICE_STATUS_HEALTHY {
		return false
	}
	return nodeConditionSet(info, eveinfo.KubeNodeConditionType_KUBE_NODE_CONDITION_TYPE_READY)
}

// snapshotterTestApp builds the app config used by TestSnapshotterUpgrade.
//
// virtMode is what the test is really parameterized on, because it selects
// which code path resolves the app image on eve-k:
//
//   - VmMode_NOHYPER makes domainmgr's kube path create a plain ReplicaSet
//     pod (hypervisor/kubevirt.go CreateReplicaPodConfig), whose image is
//     resolved by CRI and therefore by the configured snapshotter. This is
//     the path the overlayfs->erofs switch actually changes.
//   - VmMode_HVM makes it create a VMIRS instead, and pillar converts the
//     container image to a qcow2 rolled into a PVC. The app image never
//     reaches the CRI snapshotter, so this variant is the control.
//
// The image is evetest-logger-ctr rather than evetest-ubuntu-ctr because it
// has to survive in both shapes. ubuntu-ctr's init.sh ends in `exec /bin/bash`,
// which has a console in a VM but reads EOF and exits immediately in a pod
// with no stdin/tty -- the container then CrashLoopBackOffs. logger-ctr loops
// forever emitting heartbeats, so it stays up either way, and its liveness is
// observable through the EVE app-log pipeline instead of SSH (which would
// otherwise need a port forward into a pod).
//
// A VIF is mandatory, not cosmetic: CreateReplicaPodConfig refuses to build a
// pod with an empty VifList ("no network selections, exit").
func snapshotterTestApp(displayName string, niUUID uuid.UUID,
	virtMode eveconfig.VmMode) evetest.ApplicationInstanceConfig {
	return evetest.ApplicationInstanceConfig{
		DisplayName: displayName,
		Activate:    true,
		Image: evetest.DockerContainer{
			ImageName: loggerCtrImage,
			Tag:       loggerCtrTag,
		},
		VirtualizationMode: virtMode,
		CPUs:               1,
		MemoryBytes:        500 * evetest.MiB,
		NetworkAdapters: []evetest.AppNetworkAdapter{
			evetest.VirtualNetworkAdapter{
				LogicalLabel:        "vif0",
				NetworkInstanceUUID: niUUID,
				ACLAllowRules: []evetest.ACLAllowRule{
					{
						Protocol:     evetest.NetworkProtocolAny,
						RemoteSubnet: evetest.IPSubnet("0.0.0.0/0"),
					},
				},
			},
		},
	}
}

// countHeartbeats returns how many heartbeat lines the controller has received
// from the app, of those the device logged at or after since; the zero time
// counts them all. The counter restarts at 1 on every container (re)creation,
// so a rising count is proof the container is alive now -- not merely that it
// ran at some point before the upgrade.
func countHeartbeats(device *evetest.EdgeDevice, appUUID uuid.UUID, since time.Time) int {
	return len(device.GetAppLogs(appUUID, evetest.LogMsgMatch{
		MsgMatchesRegexp: *regexp.MustCompile(loggerHeartbeatRE),
		NotBefore:        since,
	}))
}

// snapshotterTestNI builds the local network instance the test app attaches to.
func snapshotterTestNI() evetest.LocalNetworkInstanceConfig {
	return evetest.LocalNetworkInstanceConfig{
		DisplayName: "local-ni",
		Port:        "eth0",
		Subnet:      evetest.IPSubnet("10.11.12.0/24"),
		DHCPRange: types.IPRange{
			Start: evetest.IPAddress("10.11.12.2"),
			End:   evetest.IPAddress("10.11.12.254"),
		},
		Gateway: evetest.IPAddress("10.11.12.1"),
		MTU:     1500,
	}
}

// activatedVersion returns the EVE version the device is actually
// running, from the SwList entry flagged Activated. Empty until device
// info has been published, so it works directly inside Eventually.
func activatedVersion(device *evetest.EdgeDevice) string {
	info := device.GetDeviceInfo()
	if info == nil {
		return ""
	}
	for _, sw := range info.GetSwList() {
		if sw.GetActivated() {
			return sw.GetShortVersion()
		}
	}
	return ""
}

// nodeHasDiskPressure reports whether kubelet has marked the node under
// disk pressure.
//
// Read with kubectl rather than from the EVE API, which cannot express
// it: types.zedkubetypes ZKubeNodeInfo only ever emits a READY
// condition, so DISK_PRESSURE is defined in the eve-api enum but never
// populated. Asserting on the API here would wait out the full timeout
// on a node that is, in fact, under pressure.
//
// A failed read is an error, not "no pressure", so a check that could not
// run cannot pass.
func nodeHasDiskPressure(device *evetest.EdgeDevice) (bool, error) {
	out, _, err := device.RunShellScript(
		`eve exec kube kubectl get nodes -o `+
			`jsonpath='{.items[*].status.conditions[?(@.type=="DiskPressure")].status}'`,
		shellTimeout, 0)
	if err != nil {
		return false, fmt.Errorf("reading the node's DiskPressure condition: %w", err)
	}
	return strings.Contains(out, "True"), nil
}

// allSystemPodsReady reports whether every pod in systemNamespaces is Ready.
// Succeeded pods (completed jobs) and evicted ones, which the old release can
// leave behind, are not expected to be Ready and are skipped. A cluster with
// no pod left to check is not ready.
func allSystemPodsReady(device *evetest.EdgeDevice) (bool, error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube kubectl get pods -A -o json`, shellTimeout, 0)
	if err != nil {
		return false, fmt.Errorf("listing pods: %w", err)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Phase      string `json:"phase"`
				Reason     string `json:"reason"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &list); err != nil {
		return false, fmt.Errorf("parsing pod list: %w", err)
	}
	seen := 0
	for _, pod := range list.Items {
		inScope := false
		for _, ns := range systemNamespaces {
			if pod.Metadata.Namespace == ns {
				inScope = true
			}
		}
		// Any other Failed pod, a helm-install Job's say, counts as not Ready.
		if !inScope || pod.Status.Phase == "Succeeded" ||
			pod.Status.Phase == "Failed" && pod.Status.Reason == "Evicted" {
			continue
		}
		seen++
		ready := false
		for _, cond := range pod.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				ready = true
			}
		}
		if !ready {
			return false, nil
		}
	}
	return seen > 0, nil
}

// migrateResult is the parsed `migrate:` summary line kube-init logs once the
// overlayfs migration has finished (images/migrate.go).
type migrateResult struct {
	Dropped, Removed, Converted, ConvertFailed int
	Freed                                      uint64
	Elapsed                                    time.Duration
}

var migrateLineRE = regexp.MustCompile(
	`migrate: dropped=(\d+) removed=(\d+) freed=(\d+) converted=(\d+) failed=(\d+) elapsed=(\S+)\s*$`)

// parseMigrateLine parses one `migrate:` summary line, with or without a log
// prefix in front of it. Lines that do not match exactly are an error.
func parseMigrateLine(line string) (migrateResult, error) {
	m := migrateLineRE.FindStringSubmatch(line)
	if m == nil {
		return migrateResult{}, fmt.Errorf("not a migrate summary line: %q", line)
	}
	var res migrateResult
	var err error
	ints := []*int{&res.Dropped, &res.Removed, nil, &res.Converted, &res.ConvertFailed}
	for i, dst := range ints {
		if dst == nil {
			continue
		}
		if *dst, err = strconv.Atoi(m[i+1]); err != nil {
			return migrateResult{}, fmt.Errorf("parsing %q: %w", line, err)
		}
	}
	if res.Freed, err = strconv.ParseUint(m[3], 10, 64); err != nil {
		return migrateResult{}, fmt.Errorf("parsing freed in %q: %w", line, err)
	}
	if res.Elapsed, err = time.ParseDuration(m[6]); err != nil {
		return migrateResult{}, fmt.Errorf("parsing elapsed in %q: %w", line, err)
	}
	return res, nil
}

// migrateLogLine returns the parsed newest `migrate:` line in kube-init's logs.
// Every line starts "kube-init: YYYY/MM/DD HH:MM:SS ", so sorting the lines
// puts the newest last even across rotated files; a device that was upgraded
// twice has two.
// It is an error if there is none: a device that ran the migration always
// logs one. Other migration lines start with "migration:" and do not match.
func migrateLogLine(device *evetest.EdgeDevice) (migrateResult, error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube sh -c "grep -rh 'kube-init:.*migrate: dropped=' /persist/kubelog/ | sort | tail -n 1"`,
		shellTimeout, 0)
	if err != nil {
		return migrateResult{}, fmt.Errorf("reading the migrate line: %w", err)
	}
	line := strings.TrimSpace(stdout)
	if line == "" {
		return migrateResult{}, fmt.Errorf("no migrate: line in /persist/kubelog/")
	}
	return parseMigrateLine(line)
}

// Lines kube-init logs about the commit wait (main.go workWaitCommit): the
// hold on the first boot after an overlayfs release, whether it found
// overlayfs snapshots left or could not tell, and its end at the commit.
var (
	commitWaitHoldRE   = regexp.MustCompile(`WAITING_COMMIT: .*; holding until .* is committed`)
	commitWaitCommitRE = regexp.MustCompile(`WAITING_COMMIT: partition \S+ committed after \S+; moving the images`)
)

// commitWaitLines returns kube-init's commit-wait and migrate: lines, oldest
// first (sortLogLines).
func commitWaitLines(device *evetest.EdgeDevice) ([]string, error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube sh -c "grep -rhE '^kube-init: .*(WAITING_COMMIT: |migrate: dropped=)' /persist/kubelog/"`,
		shellTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("reading kube-init's commit wait lines: %w", err)
	}
	var lines []string
	for _, line := range strings.Split(stdout, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	sortLogLines(lines)
	return lines, nil
}

// sortLogLines sorts kube-init's log lines, which may come from several
// rotated files, on the date and time after their "kube-init:" prefix, and
// stably, so that the lines of one second keep their order in the file.
func sortLogLines(lines []string) {
	stamp := func(line string) string {
		if f := strings.Fields(line); len(f) >= 3 {
			return f[1] + " " + f[2]
		}
		return ""
	}
	sort.SliceStable(lines, func(i, j int) bool { return stamp(lines[i]) < stamp(lines[j]) })
}

// commitWaitEvent is what one of commitWaitLines' lines records.
type commitWaitEvent int

const (
	otherEvent commitWaitEvent = iota
	holdEvent
	commitEvent
	migrateEvent
)

func (e commitWaitEvent) String() string {
	return [...]string{"other", "WAITING_COMMIT hold", "WAITING_COMMIT commit", "migrate:"}[e]
}

func classifyCommitWaitLine(line string) commitWaitEvent {
	switch {
	case commitWaitHoldRE.MatchString(line):
		return holdEvent
	case commitWaitCommitRE.MatchString(line):
		return commitEvent
	case migrateLineRE.MatchString(line):
		return migrateEvent
	}
	return otherEvent
}

// checkHeldUntilCommit verifies the lines of the first boot after an upgrade
// from an overlayfs release: a hold, then the commit, then the migrate: line,
// and no migrate: line before the commit.
func checkHeldUntilCommit(lines []string) error {
	want := holdEvent
	for _, line := range lines {
		switch ev := classifyCommitWaitLine(line); {
		case ev == migrateEvent && want != migrateEvent:
			return fmt.Errorf("kube-init migrated before the %s line: %q", want, line)
		case ev == want && want == migrateEvent:
			return nil
		case ev == want:
			want++
		}
	}
	return fmt.Errorf("no %s line in order in %q", want, lines)
}

// checkHeldWithoutCommit verifies the lines of a release EVE fell back from
// during its update test window: a hold, and neither a commit nor a
// migrate: line.
func checkHeldWithoutCommit(lines []string) error {
	held := false
	for _, line := range lines {
		switch classifyCommitWaitLine(line) {
		case holdEvent:
			held = true
		case commitEvent:
			return fmt.Errorf("kube-init saw a commit: %q", line)
		case migrateEvent:
			return fmt.Errorf("kube-init migrated: %q", line)
		}
	}
	if !held {
		return errors.New("kube-init logged no WAITING_COMMIT hold")
	}
	return nil
}

func TestCommitWaitChecks(t *testing.T) {
	const (
		hold = "kube-init: 2026/11/30 10:00:00 WAITING_COMMIT: overlayfs snapshots of " +
			"the previous release are left; holding until partition IMGB (inprogress) is committed"
		holdUnknown = "kube-init: 2026/11/30 10:00:00 WAITING_COMMIT: unknown whether overlayfs " +
			"snapshots are left (deadline exceeded); holding until partition IMGB (inprogress) is committed"
		commit = "kube-init: 2026/11/30 10:02:10 WAITING_COMMIT: partition IMGB committed " +
			"after 2m10s; moving the images"
		migrate = "kube-init: 2026/11/30 10:02:40 migrate: dropped=54 removed=216 " +
			"freed=4572655616 converted=11 failed=0 elapsed=27.762s"
		other = "kube-init: 2026/11/30 10:00:01 IMPORTING: overlayfs snapshots are left and " +
			"the update is not committed — back to WAITING_COMMIT"
		earlyCommit = "kube-init: 2026/11/30 09:59:00 WAITING_COMMIT: partition IMGB " +
			"committed after 0s; moving the images"
		earlyMigrate = "kube-init: 2026/11/30 10:01:00 migrate: dropped=0 removed=1 " +
			"freed=1 converted=0 failed=0 elapsed=1s"
	)
	for _, tt := range []struct {
		name                  string
		lines                 []string
		untilCommit, noCommit bool
	}{
		{"held, committed, migrated", []string{hold, other, commit, migrate}, true, false},
		{"held unknowing, committed, migrated", []string{holdUnknown, commit, migrate}, true, false},
		{"held, fell back", []string{other, hold}, false, true},
		{"held unknowing, fell back", []string{holdUnknown}, false, true},
		{"never held", []string{migrate}, false, false},
		{"nothing", nil, false, false},
		{"migrated while holding", []string{hold, earlyMigrate, commit, migrate}, false, false},
		{"committed, not migrated", []string{hold, commit}, false, false},
		{"commit before the hold", []string{earlyCommit, hold, migrate}, false, false},
		{"rotated file read last", []string{commit, migrate, hold, other}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sortLogLines(tt.lines)
			if err := checkHeldUntilCommit(tt.lines); (err == nil) != tt.untilCommit {
				t.Errorf("checkHeldUntilCommit = %v, want ok %v", err, tt.untilCommit)
			}
			if err := checkHeldWithoutCommit(tt.lines); (err == nil) != tt.noCommit {
				t.Errorf("checkHeldWithoutCommit = %v, want ok %v", err, tt.noCommit)
			}
		})
	}
}

func TestParseMigrateLine(t *testing.T) {
	good, err := parseMigrateLine(
		"kube-init: 2026/11/13 10:00:00 migrate: dropped=3 removed=214 freed=4560000000 converted=40 failed=0 elapsed=2m3.5s")
	if err != nil {
		t.Fatal(err)
	}
	want := migrateResult{Dropped: 3, Removed: 214, Freed: 4560000000,
		Converted: 40, ConvertFailed: 0, Elapsed: 123500 * time.Millisecond}
	if good != want {
		t.Fatalf("got %+v, want %+v", good, want)
	}
	for _, bad := range []string{
		"",
		"migration: pinned 2 images pillar downloaded",
		"migrate: dropped=3 removed=214 freed=1 converted=40 failed=0",
		"migrate: dropped=x removed=214 freed=1 converted=40 failed=0 elapsed=1s",
		"migrate: dropped=3 removed=214 freed=1 converted=40 failed=0 elapsed=soon",
	} {
		if _, err := parseMigrateLine(bad); err == nil {
			t.Errorf("parseMigrateLine(%q) succeeded", bad)
		}
	}
}

// ctrImageNames lists the image record names in one containerd namespace of
// the user containerd, optionally narrowed by a ctr label filter.
func ctrImageNames(device *evetest.EdgeDevice, namespace, filter string) ([]string, error) {
	script := fmt.Sprintf(`eve exec kube ctr --address %s -n %s images ls -q`,
		ctrUserAddress, namespace)
	if filter != "" {
		script += fmt.Sprintf(" '%s'", filter)
	}
	stdout, _, err := device.RunShellScript(script, shellTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("listing %s images (%q): %w", namespace, filter, err)
	}
	return strings.Fields(stdout), nil
}

// payloadRecords lists the records kube-init registered from the payload.
func payloadRecords(device *evetest.EdgeDevice) ([]string, error) {
	return ctrImageNames(device, k8sNamespace, payloadLabelFilter)
}

// externalBootImageTags lists the tags of the external boot image in k8s.io;
// digest names are not tags and are left out.
func externalBootImageTags(device *evetest.EdgeDevice) ([]string, error) {
	names, err := ctrImageNames(device, k8sNamespace, "")
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, name := range names {
		if strings.HasPrefix(name, externalBootImage+":") {
			tags = append(tags, name)
		}
	}
	return tags, nil
}

// imageTargets maps each image record in one namespace of the user
// containerd to the digest it names.
func imageTargets(device *evetest.EdgeDevice, namespace string) (map[string]string, error) {
	stdout, _, err := device.RunShellScript(fmt.Sprintf(
		`eve exec kube ctr --address %s -n %s images ls`, ctrUserAddress, namespace),
		shellTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("listing %s images: %w", namespace, err)
	}
	return parseImageTargets(stdout)
}

// parseImageTargets parses `ctr images ls`: REF, TYPE, DIGEST and then
// columns that may hold spaces (SIZE does).
func parseImageTargets(out string) (map[string]string, error) {
	targets := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "REF" {
			continue
		}
		if len(fields) < 3 || !strings.HasPrefix(fields[2], "sha256:") {
			return nil, fmt.Errorf("unexpected ctr images ls line: %q", line)
		}
		targets[fields[0]] = fields[2]
	}
	return targets, nil
}

func TestParseImageTargets(t *testing.T) {
	got, err := parseImageTargets(
		"REF                                              TYPE                                                 DIGEST       SIZE     PLATFORMS   LABELS\n" +
			"docker.io/lfedge/eve-external-boot-image:1.2.3   application/vnd.docker.distribution.manifest.v2+json sha256:aaa      17.0 MiB linux/amd64 io.cri-containerd.pinned=pinned\n" +
			"docker.io/lfedge/eve-external-boot-image:latest  application/vnd.docker.distribution.manifest.v2+json sha256:aaa      17.0 MiB linux/amd64 -\n")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"docker.io/lfedge/eve-external-boot-image:1.2.3":  "sha256:aaa",
		"docker.io/lfedge/eve-external-boot-image:latest": "sha256:aaa",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := parseImageTargets("busybox:latest application/x\n"); err == nil {
		t.Error("a line without a digest parsed")
	}
}

func TestCountCommitted(t *testing.T) {
	out := "KEY                       PARENT          KIND\n" +
		"sha256:layer1                             Committed\n" +
		"sha256:layer2             sha256:layer1   Committed\n" +
		"k8s.io/12/abc             sha256:layer2   Active\n" +
		"KEY PARENT KIND\n"
	if got := countCommitted(out); got != 2 {
		t.Fatalf("countCommitted = %d, want 2", got)
	}
}

// appImageRecords lists the app image records pillar created, in the
// namespaces a release may keep them in. Read before an upgrade, the result
// names the test app's image without guessing pillar's reference naming:
// nothing else on the node carries pillar's eve-downloaded label.
func appImageRecords(device *evetest.EdgeDevice) ([]string, error) {
	var all []string
	for _, ns := range []string{k8sNamespace, eveUserAppsNamespace} {
		names, err := ctrImageNames(device, ns, eveDownloadedFilter)
		if err != nil {
			return nil, err
		}
		all = append(all, names...)
	}
	return all, nil
}

// catalogNames returns the payload catalog's image names, without digests,
// read from the list shipped in the kube container.
func catalogNames(device *evetest.EdgeDevice) ([]string, error) {
	stdout, _, err := device.RunShellScript(
		"eve exec kube cat "+payloadCatalog, shellTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("reading the payload catalog: %w", err)
	}
	var names []string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, _, _ := strings.Cut(line, "@")
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("the payload catalog %s is empty", payloadCatalog)
	}
	return names, nil
}

// eveRelease returns the release string kube-init tags the external boot
// image with (/run/eve-release).
func eveRelease(device *evetest.EdgeDevice) (string, error) {
	stdout, _, err := device.RunShellScript("cat /run/eve-release", shellTimeout, 0)
	if err != nil {
		return "", fmt.Errorf("reading the EVE release: %w", err)
	}
	release := strings.TrimSpace(stdout)
	if release == "" {
		return "", fmt.Errorf("/run/eve-release is empty")
	}
	return release, nil
}

// pinnedInCRI returns which of the given image names CRI, and so kubelet,
// reports as pinned. crictl is the k3s multi-call link in the kube container,
// pointed at the user containerd explicitly rather than at whatever
// crictl.yaml k3s generated.
func pinnedInCRI(device *evetest.EdgeDevice, names []string) (pinned, unpinned []string, err error) {
	stdout, _, err := device.RunShellScript(
		"eve exec kube crictl --runtime-endpoint unix://"+ctrUserAddress+" images -o json",
		shellTimeout, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("listing CRI images: %w", err)
	}
	var list struct {
		Images []struct {
			RepoTags    []string `json:"repoTags"`
			RepoDigests []string `json:"repoDigests"`
			Pinned      bool     `json:"pinned"`
		} `json:"images"`
	}
	if err := json.Unmarshal([]byte(stdout), &list); err != nil {
		return nil, nil, fmt.Errorf("parsing crictl images: %w", err)
	}
	pinnedNames := map[string]bool{}
	for _, img := range list.Images {
		if !img.Pinned {
			continue
		}
		for _, n := range append(append([]string{}, img.RepoTags...), img.RepoDigests...) {
			pinnedNames[n] = true
		}
	}
	for _, n := range names {
		if pinnedNames[n] {
			pinned = append(pinned, n)
		} else {
			unpinned = append(unpinned, n)
		}
	}
	return pinned, unpinned, nil
}

// diskUsedMB looks up the used MB pillar reports for a path, as a disk or as
// a directory entry of the device metrics. Containerd's directory is in
// types.AppPersistPaths: volumemgr publishes a DiskMetric for it
// (handlediskmetrics.go) and zedagent reports every one of them
// (handlemetrics.go) as a MountPath entry.
func diskUsedMB(device *evetest.EdgeDevice, path string) (uint64, bool) {
	for _, d := range device.GetDeviceMetrics().GetDisk() {
		if d.GetDisk() == path || d.GetMountPath() == path {
			return d.GetUsed(), true
		}
	}
	return 0, false
}

// deviceBootTime returns when the device last booted, by its own clock, which
// is the one the cluster's event timestamps use.
func deviceBootTime(device *evetest.EdgeDevice) (time.Time, error) {
	stdout, _, err := device.RunShellScript(
		`awk '$1=="btime"{print $2}' /proc/stat`, shellTimeout, 0)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the boot time: %w", err)
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(stdout), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing boot time %q: %w", stdout, err)
	}
	return time.Unix(sec, 0), nil
}

// diskPressureEvents counts the cluster events of a diskPressureReasons
// reason that happened at or after since, except kubelet's harmless start-up
// message. Events from before (the old release's, which outlive the reboot in
// the cluster) are not counted.
func diskPressureEvents(device *evetest.EdgeDevice, since time.Time) (int, error) {
	events, err := device.KubeEventsSince(since)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, ev := range events {
		if slices.Contains(diskPressureReasons, ev.Reason) &&
			!strings.Contains(ev.Message, harmlessImageGCMessage) {
			count++
		}
	}
	return count, nil
}

// migrationHeadroomLine returns the newest line kube-init logged with the
// free bytes on containerd's filesystem before it converted the first image,
// or "" if there is none (nothing needed converting).
func migrationHeadroomLine(device *evetest.EdgeDevice) (string, error) {
	stdout, _, err := device.RunShellScript(
		`eve exec kube sh -c "grep -rh 'kube-init:.*bytes free on .* before converting' `+
			`/persist/kubelog/ | sort | tail -n 1"`,
		shellTimeout, 0)
	if err != nil {
		return "", fmt.Errorf("reading the migration headroom line: %w", err)
	}
	return strings.TrimSpace(stdout), nil
}

// persistDirSizes returns the size in bytes of every directory down to four
// levels under /persist, keyed by path. It returns nil when the device cannot
// be read, which only costs the growth log.
func persistDirSizes(device *evetest.EdgeDevice) map[string]uint64 {
	log := evetest.Logger()
	stdout, _, err := device.RunShellScript(
		`eve exec kube sh -c 'du -k -x -d 4 /persist 2>/dev/null || true'`,
		shellTimeout*5, 0)
	if err != nil {
		log.Warnf("reading /persist directory sizes: %v", err)
		return nil
	}
	sizes := map[string]uint64{}
	for _, line := range strings.Split(stdout, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		kb, parseErr := strconv.ParseUint(f[0], 10, 64)
		if parseErr != nil {
			continue
		}
		sizes[f[1]] = kb * 1024
	}
	return sizes
}

// logPersistGrowth logs the /persist directories that grew or shrank by more
// than 8 MiB since before was taken, largest change first.
func logPersistGrowth(device *evetest.EdgeDevice, label string, before map[string]uint64) {
	log := evetest.Logger()
	after := persistDirSizes(device)
	if before == nil || after == nil {
		log.Warnf("/persist growth %s: no directory sizes to compare", label)
		return
	}
	const threshold = 8 << 20
	type change struct {
		path  string
		delta int64
	}
	var changes []change
	for path, size := range after {
		delta := int64(size) - int64(before[path])
		if delta > threshold || delta < -threshold {
			changes = append(changes, change{path, delta})
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i].delta, changes[j].delta
		if a < 0 {
			a = -a
		}
		if b < 0 {
			b = -b
		}
		return a > b
	})
	if len(changes) > 40 {
		changes = changes[:40]
	}
	log.Infof("/persist directories that changed by more than 8 MiB %s: %d", label, len(changes))
	for _, c := range changes {
		log.Infof("  /persist growth %s: %+d bytes %s", label, c.delta, c.path)
	}
}
