// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package prereqs satisfies the system-level prerequisites kube-init
// needs before k3s can start: kernel modules, /var/lib mount,
// vault unsealing, network reachability, EdgeNodeInfo arrival,
// containerd start, CNI plugin staging, and friends. All operations
// are idempotent and ctx-cancellable.
package prereqs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Masterminds/semver"
	"github.com/lf-edge/eve/pkg/kube/kube-init/edgenodeinfo"
	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
	"github.com/lf-edge/eve/pkg/kube/kube-init/mgmtproxy"
	"github.com/lf-edge/eve/pkg/kube/kube-init/role"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Filesystem paths. Most are prereqs-internal; the ones used by
// other packages (monitor's running-state housekeeping) are
// exported.
const (
	// KubeLogDir is the persist-backed directory under which
	// kube-init and k3s drop their log files. Exported because
	// monitor's log rotation + crash-log capture read from it.
	KubeLogDir = "/persist/kubelog"

	// CNIBinDir / OptCNIDir / CNISrcDir are the CNI plugin
	// directories. Exported because monitor's running-state tick
	// recopies plugins when they go missing on a kube container
	// restart.
	CNIBinDir = "/var/lib/cni/bin"
	OptCNIDir = "/opt/cni/bin"
	CNISrcDir = "/usr/libexec/cni"
)

const (
	containerdUserLog    = KubeLogDir + "/containerd-user.log"
	initialK3sVersion    = KubeLogDir + "/initial_k3s_version"
	kubeRootExt4         = "/persist/vault/kube"
	kubeRootZFS          = "/dev/zvol/persist/etcd-storage"
	witnessRootVault     = "/persist/vault/witness"
	witnessRootZvol      = "/dev/zvol/persist/witness-storage"
	kubeRootMountpoint   = "/var/lib"
	persistTypeFile      = "/run/eve.persist_type"
	eveReleasePath       = "/run/eve-release"
	osReleasePath        = "/etc/os-release"
	containerdBinDir     = "/var/lib/rancher/k3s/data/current/bin"
	containerdConfigPath = "/etc/containerd/config-k3s.toml"
	containerdSockDir    = "/run/containerd-user"
	runcSymlink          = "/usr/bin/runc"
	shimSymlink          = "/usr/bin/containerd-shim-runc-v2"
	eveBridgeSrc         = "/usr/bin/eve-bridge"

	// cpuManagerStateFile is kubelet's persistent record of the
	// active CPU-manager policy. If it disagrees with the
	// kubelet-arg cpu-manager-policy in config.yaml on next
	// start, k3s refuses to boot. See CleanCPUManagerState.
	cpuManagerStateFile = "/var/lib/kubelet/cpu_manager_state"
)

// kubeletDropInPath is a kubelet config drop-in. k3s starts kubelet with
// --config-dir pointing at this directory and applies the files in
// lexical order, so it sorts after k3s's own 00-k3s-defaults.conf.
var kubeletDropInPath = "/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/99-eve.conf"

// kubeletDropIn lets a pod that uses imagePullPolicy Never run an image that
// kubelet also pulled under another name. EVE provisions app images under its
// own reference names, and with the default policy kubelet refuses them
// (ErrImageNeverPull) when it has a pull record for the same image ID under a
// different repository name. Turning the KubeletEnsureSecretPulledImages
// feature gate off instead makes kubelet fail config validation.
//
// The policy covers every pod on the node: a pod that names an image already
// there runs it without presenting that image's pull credentials, as on k3s
// releases where the feature gate is off. NeverVerifyAllowlistedImages is not
// narrower in practice. Its list takes exact names or "registry/path/*"
// prefixes, which cannot single out EVE's docker.io/<uuid>-... app images, and
// it requires verification for preloaded images that are not listed.
const kubeletDropIn = `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
imagePullCredentialsVerificationPolicy: NeverVerify
`

// Polling cadences. Test code may shrink these via t.Cleanup.
var (
	defaultPollInterval = 5 * time.Second
	filePollInterval    = 1 * time.Second
	containerdTimeout   = 30 * time.Second
	// containerdDialTimeout bounds one connection attempt on the
	// user-containerd socket.
	containerdDialTimeout = 2 * time.Second
	containerdSocket      = state.ContainerdSocket
	// zvolWait bounds the wait for a zvol's device node to appear.
	zvolWait = 10 * time.Minute
	// witnessZvolMarker is pillar's record that the install reserved a
	// witness zvol. A var so tests can redirect it.
	witnessZvolMarker = types.WitnessZvolMarker
	procNetRoute      = "/proc/net/route"
	procMounts        = "/proc/mounts"
	procRoot          = "/proc"
	hostnameBin       = "/bin/hostname"
)

// kernelModules lists modules to modprobe at startup. Individual
// failures are logged but not fatal — some modules may not exist on
// every platform variant.
//
// dm_crypt is required by Longhorn 1.9.1+ for encrypted volumes; the
// KernelModulesLoaded node condition stays False without it. The
// module is built (CONFIG_DM_CRYPT=m) and shipped under
// /lib/modules/…/kernel/drivers/md/dm-crypt.ko.xz on the EVE image —
// it just needs to be loaded here.
var kernelModules = []string{"tun", "vhost_net", "fuse", "iscsi_tcp", "dm_crypt"}

// uuidRegexp validates an RFC-4122 UUID string (lowercase or upper).
var uuidRegexp = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// RunAll orchestrates every prerequisite in the order the FSM needs:
// logging+filesystem layout → kernel modules → cgroups → network →
// device identity → vault → mounts → release info.
//
// Returns the device name, UUID, and EVE release on success.
// CheckNetwork is best-effort (logs only); the rest fail-fast.
func RunAll(ctx context.Context) (deviceName, uuid, eveRelease string, err error) {
	log.Printf("starting system prerequisites")

	for _, step := range []struct {
		name string
		fn   func() error
	}{
		{"SetupLogging", SetupLogging},
		{"LoadKernelModules", LoadKernelModules},
		{"SetupCgroup", SetupCgroup},
		{"MakeMountShared", MakeMountShared},
		{"StartISCSI", StartISCSI},
		{"FixDevNull", FixDevNull},
	} {
		if err := step.fn(); err != nil {
			return "", "", "", fmt.Errorf("%s: %w", step.name, err)
		}
	}

	if err := WaitNetwork(ctx); err != nil {
		return "", "", "", fmt.Errorf("WaitNetwork: %w", err)
	}

	deviceName, uuid, err = WaitDeviceName(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("WaitDeviceName: %w", err)
	}

	if err := WaitVault(ctx); err != nil {
		return "", "", "", fmt.Errorf("WaitVault: %w", err)
	}

	// Longhorn stats LonghornDefaultDiskPath and never creates it;
	// pillar's volumemgr creates the directory once the vault is
	// unsealed. Block until it's present so downstream install +
	// annotation calls don't run against a missing path and leave
	// the disk unschedulable.
	if err := WaitLonghornDiskPath(ctx); err != nil {
		return "", "", "", fmt.Errorf("WaitLonghornDiskPath: %w", err)
	}

	// Migrate any pre-vault kube-save-var-lib backup now that the
	// vault is available. No-op on devices that never had the
	// legacy location.
	if err := state.MigrateVarLib(); err != nil {
		return "", "", "", fmt.Errorf("MigrateVarLib: %w", err)
	}

	if err := MountKubeRoot(); err != nil {
		return "", "", "", fmt.Errorf("MountKubeRoot: %w", err)
	}

	CheckNetwork()

	if err := CleanCPUManagerState(); err != nil {
		// Non-fatal: a corrupted state file is logged but does
		// not block boot. k3s will fail to start later with a
		// clearer error message that the operator can act on.
		log.Printf("WARNING: CleanCPUManagerState: %v", err)
	}

	if err := ProvisionKubeletDropIn(); err != nil {
		return "", "", "", fmt.Errorf("ProvisionKubeletDropIn: %w", err)
	}

	eveRelease, err = WaitEveRelease(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("WaitEveRelease: %w", err)
	}

	log.Printf("all prerequisites satisfied: device=%s uuid=%s release=%s",
		deviceName, uuid, eveRelease)
	return deviceName, uuid, eveRelease, nil
}

// RunWitness satisfies the prerequisites the witness needs, which are a
// small subset of RunAll's. The witness runs no kubelet, no CNI, no
// containerd and no Longhorn, so the kernel modules, cgroup setup,
// shared-mount propagation, iSCSI daemon, Longhorn disk path and
// cpu-manager state that RunAll arranges have nothing to act on. It
// also needs no device identity: its k3s node name is fixed, and
// blocking on EdgeNodeInfo would only delay the etcd vote.
//
// What is left is what the witness genuinely depends on: somewhere to
// log, and its own /var/lib, which requires the vault to be unsealed
// first.
//
// Nothing here waits on the network. The witness has no default route
// to wait for, NIM giving its veth an address on the cluster subnet and
// no route beyond the one the prefix implies, because the only thing it
// talks to is the seed and the seed is on-link. More to the point, a
// device that hosts no witness never gets a veth at all, and blocking
// here would stop it ever reaching WITNESS_IDLE to say so. The address
// is waited for once the witness knows it is wanted, in WaitAddress.
func RunWitness(ctx context.Context) error {
	if err := SetupLogging(); err != nil {
		return fmt.Errorf("SetupLogging: %w", err)
	}
	if err := WaitVault(ctx); err != nil {
		return fmt.Errorf("WaitVault: %w", err)
	}
	if err := MountKubeRoot(); err != nil {
		return fmt.Errorf("MountKubeRoot: %w", err)
	}
	log.Printf("witness prerequisites satisfied")
	return nil
}

// ---------------------------------------------------------------------------
// Polling helpers
// ---------------------------------------------------------------------------

// waitForFile polls until path exists or ctx is cancelled.
func waitForFile(ctx context.Context, path string, interval time.Duration) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	log.Printf("waiting for %s to appear", path)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", path, ctx.Err())
		case <-ticker.C:
			if _, err := os.Stat(path); err == nil {
				log.Printf("%s appeared", path)
				return nil
			}
		}
	}
}

// waitForBlockDevice polls until path is a block device or ctx
// expires. Used for ZFS zvol arrival on `persist`.
func waitForBlockDevice(ctx context.Context, path string, interval time.Duration) error {
	log.Printf("waiting for block device %s", path)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeDevice != 0 {
			log.Printf("block device %s available", path)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for block device %s: %w", path, ctx.Err())
		case <-ticker.C:
		}
	}
}

// ---------------------------------------------------------------------------
// /proc parsers (pure functions; testable with canned input)
// ---------------------------------------------------------------------------

// isProcessRunning scans procRoot for a process whose argv contains
// cmdSubstr. Returns false on any I/O error (best-effort check).
func isProcessRunning(cmdSubstr string) bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(procRoot, name, "cmdline"))
		if err != nil {
			continue
		}
		// /proc/<pid>/cmdline uses NUL as the argv separator.
		if strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "),
			cmdSubstr) {
			return true
		}
	}
	return false
}

// containerdUserRunning reports whether the user containerd that
// StartContainerd launches is running. It is matched on argv[0] alone:
// the k3s binary behind containerdBinDir/containerd rewrites its process
// title, which leaves only the binary path, padded with blanks, in
// /proc/<pid>/cmdline, so the "-c <config>" it was started with cannot be
// matched. The path also keeps EVE's own containerd and the shims out.
func containerdUserRunning() bool {
	bin := filepath.Join(containerdBinDir, "containerd")
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(procRoot, name, "cmdline"))
		if err != nil {
			continue
		}
		argv0, _, _ := strings.Cut(string(cmdline), "\x00")
		if strings.TrimRight(argv0, " ") == bin {
			return true
		}
	}
	return false
}

// ContainerdRunning reports whether the user containerd runs.
func ContainerdRunning() bool {
	return containerdUserRunning()
}

// ContainerdExited reports whether the user containerd is gone: nothing
// answers on its socket and no user containerd process runs. One that is
// running but not answering yet is not gone.
func ContainerdExited() bool {
	return !containerdAnswers() && !containerdUserRunning()
}

// containerdAnswers reports whether something accepts connections on the
// user-containerd socket. A containerd that was killed leaves its socket
// file behind, so the file existing proves nothing.
func containerdAnswers() bool {
	conn, err := net.DialTimeout("unix", containerdSocket, containerdDialTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// hasDefaultRoute reports whether procNetRoute lists a default route
// (destination 00000000, mask 00000000). Returns false on I/O error.
func hasDefaultRoute() bool {
	f, err := os.Open(procNetRoute)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return scanForDefaultRoute(f)
}

// scanForDefaultRoute is the pure half of hasDefaultRoute, factored
// out so tests can drive it with canned /proc/net/route content.
func scanForDefaultRoute(r io.Reader) bool {
	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		if first {
			first = false // header line
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 {
			continue
		}
		if fields[1] == "00000000" && fields[7] == "00000000" {
			return true
		}
	}
	return false
}

// isMounted reports whether mountpoint appears in procMounts.
func isMounted(mountpoint string) bool {
	f, err := os.Open(procMounts)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return scanForMountpoint(f, mountpoint)
}

func scanForMountpoint(r io.Reader, mountpoint string) bool {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[1] == mountpoint {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Command + filesystem helpers
// ---------------------------------------------------------------------------

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		log.Printf("command failed: %s %s: %v: %s",
			name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func runCmdOutput(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w",
			name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func mkdirAll(path string, perm os.FileMode) error {
	if err := os.MkdirAll(path, perm); err != nil {
		return fmt.Errorf("mkdir %s: %w", path, err)
	}
	return nil
}

// symlinkIfNeeded creates dst → src when src exists and dst is not
// already pointing there. Missing src silently no-ops.
func symlinkIfNeeded(src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		log.Printf("symlink source %s does not exist, skipping", src)
		return nil
	}
	if target, err := os.Readlink(dst); err == nil && target == src {
		return nil
	}
	// Best-effort cleanup before recreating.
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		log.Printf("warning: remove existing %s: %v", dst, err)
	}
	if err := os.Symlink(src, dst); err != nil {
		return fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
	}
	log.Printf("created symlink %s -> %s", dst, src)
	return nil
}

func copyFile(src, dst string) (retErr error) {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	defer func() {
		if cerr := out.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("copy %s -> %s: %w", src, dst, err)
	}
	return nil
}

func copyDirContents(srcDir, dstDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", srcDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if err := copyFile(filepath.Join(srcDir, entry.Name()),
			filepath.Join(dstDir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

// WaitNetwork blocks until /proc/net/route shows a default route.
func WaitNetwork(ctx context.Context) error {
	log.Printf("waiting for default route")
	ticker := time.NewTicker(defaultPollInterval)
	defer ticker.Stop()
	for {
		if hasDefaultRoute() {
			log.Printf("default route found")
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for default route: %w", ctx.Err())
		case <-ticker.C:
			log.Printf("still waiting for default route...")
		}
	}
}

// addrWait bounds the wait for NIM to plug the witness veth and address
// it. The two are driven by the same EdgeNodeClusterStatus this daemon
// just read, so they race by a reconciliation at most; expiry retries
// CONFIGURING rather than failing anything.
var addrWait = 2 * time.Minute

// WaitAddress waits until ip is assigned to an interface in this network
// namespace, which for the witness is how it learns NIM has plugged its
// veth. Waiting here rather than starting k3s blind turns a missing veth
// into one clear message instead of an etcd crash loop against an
// address the machine does not hold.
func WaitAddress(ctx context.Context, ip string) error {
	ctx, cancel := context.WithTimeout(ctx, addrWait)
	defer cancel()
	ticker := time.NewTicker(filePollInterval)
	defer ticker.Stop()
	// Announce a wait only once it is one: CONFIGURING retries this
	// every few seconds and the address is usually already there.
	announced := false
	for {
		if held, err := holdsAddress(ip); err != nil {
			return err
		} else if held {
			if announced {
				log.Printf("%s is up", ip)
			}
			return nil
		}
		if !announced {
			log.Printf("waiting for %s to appear in this netns", ip)
			announced = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", ip, ctx.Err())
		case <-ticker.C:
		}
	}
}

func holdsAddress(ip string) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, fmt.Errorf("list interface addresses: %w", err)
	}
	return addrsContain(addrs, ip), nil
}

// addrsContain is the pure half of holdsAddress.
func addrsContain(addrs []net.Addr, ip string) bool {
	want := net.ParseIP(ip)
	if want == nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if ok && ipNet.IP.Equal(want) {
			return true
		}
	}
	return false
}

// CheckNetwork is a best-effort external connectivity probe. Failure
// is logged, never returned — kube-init must still proceed when the
// controller-side connectivity is constrained.
func CheckNetwork() {
	log.Printf("checking external network connectivity")
	out, err := exec.Command("curl", "-o", "/dev/null", "-w", "%{http_code}",
		"-s", "--max-time", "10", "https://get.k3s.io").Output()
	if err != nil {
		log.Printf("network connectivity check failed: %v (non-fatal)", err)
		return
	}
	code := strings.TrimSpace(string(out))
	if code == "200" {
		log.Printf("external network connectivity confirmed")
	} else {
		log.Printf("network connectivity check returned HTTP %s (non-fatal)", code)
	}
}

// ---------------------------------------------------------------------------
// Vault + persist mount
// ---------------------------------------------------------------------------

// WaitVault loops on `vaultmgr waitUnsealed` until it returns 0 or
// ctx expires. vaultmgr is built against pillar's libraries, so we
// inject LD_LIBRARY_PATH pointing at pillar's rootfs.
func WaitVault(ctx context.Context) error {
	log.Printf("waiting for vault to be unsealed")
	const pillarRootfs = "/hostfs/containers/services/pillar/rootfs"
	vaultmgrBin := pillarRootfs + "/opt/zededa/bin/vaultmgr"
	ldLibPath := pillarRootfs + "/usr/lib"

	ticker := time.NewTicker(defaultPollInterval)
	defer ticker.Stop()
	attempt := 0
	for {
		attempt++
		cmd := exec.CommandContext(ctx, vaultmgrBin, "waitUnsealed")
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+ldLibPath)
		out, err := cmd.CombinedOutput()
		if err == nil {
			log.Printf("vault unsealed (attempt %d)", attempt)
			return nil
		}
		log.Printf("vault not ready (attempt %d): %v: %s",
			attempt, err, strings.TrimSpace(string(out)))
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for vault: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// WaitLonghornDiskPath blocks until kubectlx.LonghornDefaultDiskPath
// exists as a directory. volumemgr creates the path once the vault
// is unsealed; Longhorn only stats it, so we must not install/
// annotate Longhorn against a missing path.
func WaitLonghornDiskPath(ctx context.Context) error {
	log.Printf("waiting for Longhorn disk path %s", kubectlx.LonghornDefaultDiskPath)
	ticker := time.NewTicker(defaultPollInterval)
	defer ticker.Stop()
	for {
		if info, err := os.Stat(kubectlx.LonghornDefaultDiskPath); err == nil && info.IsDir() {
			log.Printf("Longhorn disk path %s ready", kubectlx.LonghornDefaultDiskPath)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w",
				kubectlx.LonghornDefaultDiskPath, ctx.Err())
		case <-ticker.C:
		}
	}
}

// MountKubeRoot binds or mounts the persistent storage at
// kubeRootMountpoint based on /run/eve.persist_type. No-op when
// already mounted (idempotent).
//
// The witness gets its own storage, never the kube zvol: mounting that
// would put both k3s instances' etcd on one filesystem, overwriting
// each other's server/db. It prefers a dedicated witness zvol, which
// only exists when the device was installed with the corresponding
// install option, and otherwise binds a vault directory.
//
// The fallback is the upgrade path, not a stopgap. These zvols are
// thick-provisioned and the vault zvol claims the whole remaining pool,
// so a device already in the field has no free space to carve a witness
// zvol out of and will always land here.
func MountKubeRoot() error {
	if isMounted(kubeRootMountpoint) {
		log.Printf("%s already mounted, skipping", kubeRootMountpoint)
		return nil
	}
	if role.IsWitness() {
		return mountWitnessRoot()
	}
	data, err := os.ReadFile(persistTypeFile)
	if err != nil {
		return fmt.Errorf("read persist type from %s: %w", persistTypeFile, err)
	}
	persistType := strings.TrimSpace(string(data))

	switch persistType {
	case "zfs":
		log.Printf("using ZFS persistent storage")
		return mountZvolRoot(kubeRootZFS)

	case "ext4":
		log.Printf("using ext4 persistent storage")
		return bindVaultRoot(kubeRootExt4)

	default:
		return fmt.Errorf("unsupported persist type: %q", persistType)
	}
}

// mountWitnessRoot mounts the witness's persistent storage: the
// dedicated zvol when the install reserved one, otherwise a bind of its
// vault directory.
//
// The marker, not the device node, decides which. A missing device node
// is ambiguous on its own: it means either that no zvol was ever
// reserved, or that its node has not appeared yet, and those need
// opposite responses. Guessing wrong in the second case would silently
// start the witness on empty vault-backed storage while its etcd state
// sits on the zvol, so it would rejoin as a fresh member.
//
// For the same reason a reserved-but-absent zvol is fatal rather than a
// fallback. A witness that does not start costs one vote; a witness that
// starts on the wrong storage discards its etcd identity.
func mountWitnessRoot() error {
	useZvol, err := witnessZvolReserved()
	if err != nil {
		return err
	}
	if !useZvol {
		log.Printf("no witness zvol reserved, using %s", witnessRootVault)
		return bindVaultRoot(witnessRootVault)
	}

	log.Printf("witness zvol reserved")
	return mountZvolRoot(witnessRootZvol)
}

// mountZvolRoot waits for a zvol's device node to appear, then mounts it
// on kubeRootMountpoint. The wait is bounded because the FSM upstream
// has no other watchdog over this step.
func mountZvolRoot(dev string) error {
	ctx, cancel := context.WithTimeout(context.Background(), zvolWait)
	defer cancel()
	if err := waitForBlockDevice(ctx, dev, filePollInterval); err != nil {
		return fmt.Errorf("wait for zvol %s: %w", dev, err)
	}
	if err := syscall.Mount(dev, kubeRootMountpoint, "ext4", 0, ""); err != nil {
		return fmt.Errorf("mount %s to %s: %w", dev, kubeRootMountpoint, err)
	}
	log.Printf("mounted %s to %s", dev, kubeRootMountpoint)
	return nil
}

// witnessZvolReserved reports whether the install reserved a witness
// zvol. An unreadable marker is an error rather than a false: the two
// answers pick different backing stores, so guessing is worse than
// refusing.
func witnessZvolReserved() (bool, error) {
	if _, err := os.Stat(witnessZvolMarker); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", witnessZvolMarker, err)
	}
	return true, nil
}

// bindVaultRoot bind-mounts a vault directory onto kubeRootMountpoint,
// creating it first if needed.
func bindVaultRoot(src string) error {
	if err := mkdirAll(src, 0755); err != nil {
		return err
	}
	if err := syscall.Mount(src, kubeRootMountpoint, "",
		syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind mount %s to %s: %w",
			src, kubeRootMountpoint, err)
	}
	log.Printf("bind-mounted %s to %s", src, kubeRootMountpoint)
	return nil
}

// ---------------------------------------------------------------------------
// Device identity + EVE release
// ---------------------------------------------------------------------------

// WaitDeviceName blocks until the EdgeNodeInfo subscription
// delivers its first payload, returning the operator-chosen
// DeviceName and the device UUID (from /bin/hostname, validated
// against the RFC-4122 shape).
//
// The Kubernetes node-name drop-in is rendered later by k3s.Configure
// — this function only resolves identity.
func WaitDeviceName(ctx context.Context) (deviceName, uuid string, err error) {
	log.Printf("waiting for device name from controller")
	info, err := edgenodeinfo.WaitForFirst(ctx)
	if err != nil {
		return "", "", fmt.Errorf("wait for EdgeNodeInfo: %w", err)
	}
	if info.DeviceName == "" {
		return "", "", fmt.Errorf("DeviceName is empty in EdgeNodeInfo subscription")
	}
	log.Printf("device name: %s", info.DeviceName)

	uuid, err = waitForValidUUID(ctx)
	if err != nil {
		return "", "", err
	}
	log.Printf("device UUID: %s", uuid)
	return info.DeviceName, uuid, nil
}

// waitForValidUUID polls /bin/hostname until its output matches an
// RFC-4122 UUID. Pillar sets the kernel hostname to the device UUID
// during onboarding, so an unparsable value means onboarding is
// still in progress.
func waitForValidUUID(ctx context.Context) (string, error) {
	ticker := time.NewTicker(defaultPollInterval)
	defer ticker.Stop()
	for {
		out, err := runCmdOutput(hostnameBin)
		if err == nil && uuidRegexp.MatchString(out) {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("waiting for valid UUID: %w", ctx.Err())
		case <-ticker.C:
			log.Printf("waiting for valid UUID from %s (got %q)",
				hostnameBin, out)
		}
	}
}

// WaitEveRelease waits for /run/eve-release, mirrors it into
// /etc/os-release as PRETTY_NAME, and returns the release string.
func WaitEveRelease(ctx context.Context) (string, error) {
	log.Printf("waiting for EVE release info")
	if err := waitForFile(ctx, eveReleasePath, filePollInterval); err != nil {
		return "", err
	}
	data, err := os.ReadFile(eveReleasePath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", eveReleasePath, err)
	}
	release := strings.TrimSpace(string(data))
	if release == "" {
		return "", fmt.Errorf("empty EVE release in %s", eveReleasePath)
	}
	log.Printf("EVE release: %s", release)
	osContent := fmt.Sprintf("PRETTY_NAME=\"%s\"\n", release)
	if err := os.WriteFile(osReleasePath, []byte(osContent), 0644); err != nil {
		return "", fmt.Errorf("write %s: %w", osReleasePath, err)
	}
	log.Printf("wrote %s with PRETTY_NAME=%s", osReleasePath, release)
	return release, nil
}

// ---------------------------------------------------------------------------
// Kernel modules + cgroup + iSCSI + /dev/null
// ---------------------------------------------------------------------------

// LoadKernelModules modprobe's every entry in kernelModules.
// Individual failures are logged but do not abort: some modules
// (e.g. iscsi_tcp on minimal kernels) may legitimately be absent.
func LoadKernelModules() error {
	log.Printf("loading kernel modules: %v", kernelModules)
	for _, mod := range kernelModules {
		if err := runCmd("modprobe", mod); err != nil {
			log.Printf("warning: failed to load module %s: %v "+
				"(may not be available on this platform)", mod, err)
		} else {
			log.Printf("loaded kernel module: %s", mod)
		}
	}
	if err := mkdirAll("/run/lock", 0755); err != nil {
		log.Printf("warning: failed to create /run/lock: %v", err)
	}
	return nil
}

// fstabPath is the fstab SetupCgroup edits; tests point it elsewhere.
var fstabPath = "/etc/fstab"

// SetupCgroup ensures /etc/fstab carries the cgroup v2 mount entry and no
// cgroup v1 one.
func SetupCgroup() error {
	const cgroupEntry = "cgroup2 /sys/fs/cgroup cgroup2 defaults 0 0"
	data, err := os.ReadFile(fstabPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", fstabPath, err)
	}
	var lines []string
	found := false
	if len(data) > 0 {
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == "/sys/fs/cgroup" {
				if fields[2] != "cgroup2" {
					continue // the v1 entry
				}
				found = true
			}
			lines = append(lines, line)
		}
	}
	if !found {
		lines = append(lines, cgroupEntry)
	}
	out := strings.Join(lines, "\n") + "\n"
	if out == string(data) {
		log.Printf("cgroup fstab entry already present")
		return nil
	}
	if err := os.WriteFile(fstabPath, []byte(out), 0644); err != nil {
		return fmt.Errorf("write %s: %w", fstabPath, err)
	}
	log.Printf("set the cgroup v2 mount entry in %s", fstabPath)
	return nil
}

// MakeMountShared runs `mount --make-rshared /` so k3s can propagate
// mounts under it.
func MakeMountShared() error {
	log.Printf("making / mount shared (rshared)")
	if err := runCmd("mount", "--make-rshared", "/"); err != nil {
		return fmt.Errorf("make-rshared /: %w", err)
	}
	log.Printf("/ is now rshared")
	return nil
}

// StartISCSI starts /usr/sbin/iscsid as a detached background
// process if it isn't already running.
func StartISCSI() error {
	if isProcessRunning("iscsid") {
		log.Printf("iscsid already running")
		return nil
	}
	log.Printf("starting iscsid")
	cmd := exec.Command("/usr/sbin/iscsid")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start iscsid: %w", err)
	}
	log.Printf("iscsid started (PID %d)", cmd.Process.Pid)
	// iscsid daemonises itself; reap the immediate child to avoid a zombie.
	go func() { _ = cmd.Wait() }()
	return nil
}

// FixDevNull chmods /dev/null to 0666. Some container runtimes
// inherit a stricter mode from the host bind, which then breaks
// pods that write to it.
func FixDevNull() error {
	if err := os.Chmod("/dev/null", 0666); err != nil {
		return fmt.Errorf("chmod /dev/null: %w", err)
	}
	log.Printf("set /dev/null permissions to 0666")
	return nil
}

// CleanCPUManagerState removes /var/lib/kubelet/cpu_manager_state
// when its recorded policyName is "none". The CPU-manager policy
// is set via kubelet-arg in pkg/kube/config.yaml; if a previous
// boot ran with a different policy, the on-disk state file holds
// the OLD policy and kubelet refuses to start with the message
// "static policy: configured but state file contains invalid
// state".
//
// Only "none" policy files are removed — a node already running the
// right policy (e.g. "static") keeps its state. A missing file is a
// no-op; a corrupted file (unparsable JSON) is logged and left alone.
func CleanCPUManagerState() error {
	data, err := os.ReadFile(cpuManagerStateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", cpuManagerStateFile, err)
	}
	var state struct {
		PolicyName string `json:"policyName"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		log.Printf("WARNING: parse %s: %v (leaving in place)",
			cpuManagerStateFile, err)
		return nil
	}
	if state.PolicyName != "none" {
		log.Printf("cpu_manager_state policyName=%q, no action",
			state.PolicyName)
		return nil
	}
	log.Printf("removing stale cpu_manager_state (policyName=none) from %s",
		cpuManagerStateFile)
	if err := os.Remove(cpuManagerStateFile); err != nil {
		return fmt.Errorf("remove %s: %w", cpuManagerStateFile, err)
	}
	return nil
}

// ProvisionKubeletDropIn writes the kubelet config drop-in before k3s starts.
// The content is rewritten only when it differs from what is on disk.
func ProvisionKubeletDropIn() error {
	cur, err := os.ReadFile(kubeletDropInPath)
	if err == nil && string(cur) == kubeletDropIn {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kubeletDropInPath), 0755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(kubeletDropInPath), err)
	}
	if err := os.WriteFile(kubeletDropInPath, []byte(kubeletDropIn), 0644); err != nil {
		return fmt.Errorf("write %s: %w", kubeletDropInPath, err)
	}
	log.Printf("wrote kubelet config drop-in %s", kubeletDropInPath)
	return nil
}

// SetupLogging creates the kube log directory, symlinks /var/log
// at it (so any logger that defaults to /var/log lands on persist),
// pre-creates the k3s config drop-in directory, and for the kube role
// makes sure the initial k3s version is recorded. This is RunAll's first
// step, before any k3s binary is reachable (the image ships none; the
// binary lives under /var/lib, mounted by MountKubeRoot, and
// k3s.EnsureInstalled links /usr/bin/k3s), so a node with no version
// recorded gets the one this release pins.
func SetupLogging() error {
	if err := mkdirAll(KubeLogDir, 0755); err != nil {
		return err
	}
	if target, err := os.Readlink("/var/log"); err != nil || target != KubeLogDir {
		// Best-effort: RemoveAll then symlink. A failure to remove
		// (e.g. /var/log is a non-empty dir we lack perms to wipe)
		// is logged via the symlink call below.
		_ = os.RemoveAll("/var/log")
		if err := os.Symlink(KubeLogDir, "/var/log"); err != nil {
			return fmt.Errorf("symlink /var/log -> %s: %w", KubeLogDir, err)
		}
		log.Printf("symlinked /var/log -> %s", KubeLogDir)
	}
	if err := mkdirAll(k3s.K3sConfigDir, 0755); err != nil {
		return err
	}
	if !role.IsWitness() {
		if err := recordInitialK3sVersion(initialK3sVersion,
			k3s.K3sVersion); err != nil {
			log.Printf("warning: record initial k3s version: %v "+
				"(pillar refuses k3s.version while it is missing or unparsable)", err)
		}
	}
	return nil
}

// recordInitialK3sVersion keeps in path the floor for pillar's
// k3s.version check, which parses ">=" followed by the file's content as
// a semver constraint and refuses older versions. The file holds one
// line: a full k3s version such as v1.34.2+k3s1, and nothing else.
//
// A full version is kept, so a node keeps the floor it started with;
// whitespace around it is dropped. A missing file, or one holding
// anything else, is rewritten with shipped. A file that cannot be read
// is reported and left as it is.
func recordInitialK3sVersion(path, shipped string) error {
	data, err := os.ReadFile(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	version := strings.TrimSpace(string(data))
	if !fullVersion(version) {
		version = shipped
	}
	if string(data) == version+"\n" {
		return nil
	}
	if err := state.AtomicWriteFile(path, []byte(version+"\n"), 0644); err != nil {
		return err
	}
	held := fmt.Sprintf("the file held %q", data)
	if missing {
		held = "no file"
	}
	log.Printf("recorded initial k3s version %s (%s)", version, held)
	return nil
}

// fullVersion reports whether s is a complete version with a leading v,
// such as v1.34.2+k3s1: semver parses it and writes it back, without the
// v, unchanged. v1 and v1.34 parse too, as 1.0.0 and 1.34.0, but would
// lower pillar's floor.
func fullVersion(s string) bool {
	v, err := semver.NewVersion(s)
	return err == nil && s == "v"+v.String()
}

// ---------------------------------------------------------------------------
// User containerd
// ---------------------------------------------------------------------------

// readClusterAddrForProxy returns the local node's cluster IP and
// prefix length for mgmtproxy NO_PROXY assembly, or ("", 0) if the
// EdgeNodeClusterStatus has not been published yet (cold boot,
// single-node device). Best-effort: any read error is silently
// swallowed because mgmtproxy.NoProxy degrades to the base CIDR
// list and that is correct (slightly broader) behaviour.
func readClusterAddrForProxy() (string, int) {
	cs, err := k3s.GetClusterStatus()
	if err != nil || cs == nil {
		return "", 0
	}
	return cs.ClusterIP, cs.PrefixLen
}

// containerdStartMu serialises StartContainerd, which the FSM calls at
// boot and the containerd watchdog calls on recovery.
var containerdStartMu sync.Mutex

// EnsureContainerd restarts the user containerd when it no longer
// answers on its socket and its process is gone. A process that is
// still running but not answering is left alone: it may still be
// starting, and a second containerd beside it would fight it for the
// socket.
func EnsureContainerd(ctx context.Context) error {
	if containerdAnswers() {
		return nil
	}
	if containerdUserRunning() {
		log.Printf("WARNING: user containerd is running but not answering on %s",
			containerdSocket)
		return nil
	}
	log.Printf("WARNING: user containerd is not running — restarting it")
	return StartContainerd(ctx)
}

// StartContainerd brings up the user-side containerd that k3s'
// kubelet talks to. Sets up runc/shim symlinks, starts containerd
// as a detached process if not already running, and waits until it
// answers on its socket.
func StartContainerd(ctx context.Context) error {
	containerdStartMu.Lock()
	defer containerdStartMu.Unlock()
	log.Printf("setting up containerd")
	if err := symlinkIfNeeded(filepath.Join(containerdBinDir, "runc"),
		runcSymlink); err != nil {
		return err
	}
	if err := symlinkIfNeeded(filepath.Join(containerdBinDir, "containerd-shim-runc-v2"),
		shimSymlink); err != nil {
		return err
	}
	if containerdUserRunning() {
		log.Printf("user containerd already running")
		return waitForContainerdSock(ctx)
	}
	if err := mkdirAll(containerdSockDir, 0755); err != nil {
		return err
	}
	logFile, err := os.OpenFile(containerdUserLog,
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("open containerd log %s: %w", containerdUserLog, err)
	}
	cmd := exec.Command(filepath.Join(containerdBinDir, "containerd"),
		"-c", containerdConfigPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Route containerd's CRI image-pull client through pillar's
	// cost-aware mgmtproxy. Env is scoped to this command only —
	// the k3s server (kubelet, apiserver, controller-manager,
	// scheduler) is launched separately by the supervisor and must
	// NOT see HTTPS_PROXY, otherwise intra-cluster HTTPS gets
	// routed through the proxy and breaks the cluster.
	//
	// Cluster IP+prefix come from EdgeNodeClusterStatus when
	// available; absent (very early boot, single-node) yields just
	// the base NO_PROXY list and is harmless.
	clusterIP, prefixLen := readClusterAddrForProxy()
	cmd.Env = append(os.Environ(), mgmtproxy.Env(clusterIP, prefixLen)...)

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start containerd: %w", err)
	}
	log.Printf("started user containerd (PID %d)", cmd.Process.Pid)

	// Sentinel for operators: containerd unsets HTTPS_PROXY after
	// reading it for the CRI client, so /proc/<pid>/environ becomes
	// unreliable. The sentinel file documents exactly what was
	// passed at launch. Failure to write is non-fatal.
	if err := mgmtproxy.WriteContainerdSentinel(
		cmd.Process.Pid, clusterIP, prefixLen); err != nil {
		log.Printf("WARNING: write mgmtproxy sentinel: %v", err)
	}
	// Reap the immediate child so the kernel doesn't accumulate
	// zombies if containerd later exits, and record how it ended:
	// containerd itself logs nothing when it is killed. The detached
	// process keeps its own fd on the log file.
	go func(pid int) {
		if err := cmd.Wait(); err != nil {
			log.Printf("WARNING: user containerd (PID %d) exited: %v", pid, err)
		} else {
			log.Printf("WARNING: user containerd (PID %d) exited with status 0", pid)
		}
		// A failed close here means we just leaked an fd on
		// containerd's old log. Operationally non-fatal, but worth
		// surfacing because repeated leaks would eventually
		// exhaust the daemon's fd table.
		if err := logFile.Close(); err != nil {
			log.Printf("WARNING: close containerd log: %v", err)
		}
	}(cmd.Process.Pid)
	return waitForContainerdSock(ctx)
}

// waitForContainerdSock waits up to containerdTimeout for the user
// containerd to answer on its socket. The file alone is not enough: a
// killed containerd leaves it behind.
func waitForContainerdSock(ctx context.Context) error {
	deadline := time.After(containerdTimeout)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if containerdAnswers() {
			log.Printf("containerd socket ready: %s", containerdSocket)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for containerd socket: %w", ctx.Err())
		case <-deadline:
			return fmt.Errorf("timed out after %s waiting for containerd socket %s",
				containerdTimeout, containerdSocket)
		case <-ticker.C:
		}
	}
}

// ---------------------------------------------------------------------------
// CNI plugins
// ---------------------------------------------------------------------------

// CopyCNIPlugins stages the CNI binaries into both legacy
// (/var/lib/cni/bin) and modern (/opt/cni/bin) locations, and drops
// in the EVE-specific eve-bridge binary alongside them.
func CopyCNIPlugins() error {
	log.Printf("copying CNI plugins")
	for _, dir := range []string{CNIBinDir, OptCNIDir} {
		if err := mkdirAll(dir, 0755); err != nil {
			return err
		}
		if err := copyDirContents(CNISrcDir, dir); err != nil {
			return fmt.Errorf("copy CNI plugins to %s: %w", dir, err)
		}
		dst := filepath.Join(dir, "eve-bridge")
		if err := copyFile(eveBridgeSrc, dst); err != nil {
			return fmt.Errorf("copy eve-bridge to %s: %w", dir, err)
		}
	}
	log.Printf("CNI plugins installed")
	return nil
}
