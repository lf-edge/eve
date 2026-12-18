// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Helpers observing and changing the state the vault key depends on: whether
// the vault is open, how it was unlocked, and what vaultmgr logged about it.

package security

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

const (
	vaultStatusFile = "/run/vaultmgr/VaultStatus/" + pillartypes.DefaultVaultName + ".json"

	// types.VaultUnlockMethod values, restated because evetest pins a pillar
	// release older than the field.
	unlockTPMLocalSealed = 1
	unlockControllerKey  = 2

	vaultOpenTimeout = 5 * time.Minute

	// newlogd appends records to /persist/newlog/collect as they are logged, so
	// a message is readable on the device seconds after the fact.
	vaultLogTimeout = 2 * time.Minute

	// Upper bound on the settle reboots of settleVaultSeal.
	maxSettleReboots = 3

	shellCmdTimeout = 90 * time.Second

	// Only reached when the HYPERVISOR parameter selects EVE-k.
	clusterNodeReadyTimeout = 20 * time.Minute
)

// vaultStatus mirrors the fields of types.VaultStatus that these tests read.
// The publication is decoded here rather than into the pillar type because
// evetest pins a pillar release predating UnlockMethod.
type vaultStatus struct {
	Status             int
	ConversionComplete bool
	UnlockMethod       int
	MismatchingPCRs    []int
	Error              string
}

// settleVaultSeal reboots until the vault is opened by the local TPM seal.
//
// A device seals its vault key on its first boot, before onboarding writes the
// per-device /config files (device.cert.pem, tpm_credential, soft_serial).
// measure-config records those by existence into PCR14, so the next boot's PCR14
// no longer satisfies the sealing policy: the local unseal fails, the
// controller-provided key unlocks the vault, and that re-seals against the
// settled /config. Only from the boot after that does the local seal hold.
// Injecting the fault before this settles measures the PCR14 re-seal instead --
// the recovery would then arrive over the controller-key path and the local-seal
// assertion could not be made.
func settleVaultSeal(t *WithT, device *evetest.EdgeDevice,
	filesystem evetest.Filesystem) {
	for i := 0; i < maxSettleReboots; i++ {
		device.RequestReboot(false, true)
		waitForVaultOpen(t, device, filesystem, "after a settle reboot")
		if readVaultStatus(t, device).UnlockMethod == unlockTPMLocalSealed {
			return
		}
	}
	st := readVaultStatus(t, device)
	t.Expect(st.UnlockMethod).To(Equal(unlockTPMLocalSealed),
		"the vault seal did not settle to the local TPM key within %d reboots "+
			"(unlockMethod=%d mismatchingPCRs=%v); until it does, a recovery over "+
			"the controller key cannot be told apart from a PCR re-seal",
		maxSettleReboots, st.UnlockMethod, st.MismatchingPCRs)
}

// waitForVaultOpen blocks until vaultmgr reports the default vault as unlocked
// with no error, and on ZFS until the vault's ext4-on-zvol is actually mounted
// -- vaultmgr's status follows the dataset key, which is loaded before the mount
// happens.
func waitForVaultOpen(t *WithT, device *evetest.EdgeDevice,
	filesystem evetest.Filesystem, when string) {
	t.Eventually(func(g Gomega) {
		data, err := device.ReadFile(vaultStatusFile)
		g.Expect(err).ToNot(HaveOccurred())
		var st vaultStatus
		g.Expect(json.Unmarshal(data, &st)).To(Succeed())
		g.Expect(st.Status).To(
			Equal(int(eveinfo.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED)),
			"vault status is %d", st.Status)
		g.Expect(st.Error).To(BeEmpty())
	}, vaultOpenTimeout, pollingInterval).Should(Succeed(),
		"the vault must be unlocked "+when)

	if filesystem != evetest.FilesystemZFS {
		return
	}
	t.Eventually(func() error {
		_, _, err := device.RunShellScript(
			"eve exec pillar mountpoint -q "+pillartypes.SealedDirName,
			shellCmdTimeout, 0)
		return err
	}, vaultOpenTimeout, pollingInterval).Should(Succeed(),
		pillartypes.SealedDirName+" must be mounted "+when)
}

// readVaultStatus returns the current VaultStatus publication for the default
// vault.
func readVaultStatus(t Gomega, device *evetest.EdgeDevice) vaultStatus {
	data, err := device.ReadFile(vaultStatusFile)
	t.Expect(err).ToNot(HaveOccurred(), "failed to read %s", vaultStatusFile)
	var st vaultStatus
	t.Expect(json.Unmarshal(data, &st)).To(Succeed(),
		"failed to decode %s", vaultStatusFile)
	return st
}

// newlogCount returns how many records in the device's on-disk logs contain
// pattern.
//
// newlogd writes every device log record twice, to a keep and an upload
// stream, and loguploader deletes the upload copy once it is sent, so only the
// keep stream is counted: its plaintext chunks in collect/ and the gzipped
// ones in keepSentQueue/. Counting both streams made the count drop whenever an
// upload went out between two counts. collect/ holds only the last few minutes
// because newlogd rotates on size or a timer, so anything older -- including
// most of the current boot -- is already in keepSentQueue/. While a chunk is
// being compressed it is in both places, so duplicate records are dropped; each
// record carries a nanosecond timestamp, so two distinct ones never match. One
// zcat or cat per file keeps the argument list bounded. The plaintext chunks
// need cat: pillar's zcat is BusyBox's, whose -f does not pass plaintext
// through.
func newlogCount(t *WithT, device *evetest.EdgeDevice, pattern string) int {
	out := runInPillar(t, device,
		"sh -c '{ find /persist/newlog/keepSentQueue -name \"dev.log.*\" -exec zcat {} \\; ; "+
			"find /persist/newlog/collect -name \"dev.log.keep.*\" -exec cat {} \\; ; } "+
			"| grep -a -F -- \""+pattern+"\" | sort -u | wc -l'")
	count, err := strconv.Atoi(strings.TrimSpace(out))
	t.Expect(err).ToNot(HaveOccurred(),
		"unexpected record count %q for pattern %q", out, pattern)
	return count
}

// expectNewlogGrew waits until the device has logged pattern more times than
// base, i.e. since base was counted.
func expectNewlogGrew(t *WithT, device *evetest.EdgeDevice, pattern string,
	base int, description string) {
	t.Eventually(func() int {
		return newlogCount(t, device, pattern)
	}, vaultLogTimeout, pollingInterval).Should(BeNumerically(">", base),
		"%s (no new log record containing %q; still %d)", description, pattern, base)
}

// runInPillar runs a command in the pillar container and returns its stdout.
// The vault and the logs are reachable from there in both layouts: on ZFS
// /persist/vault is an ext4-on-zvol mounted in pillar's mount namespace, not in
// the one the device's management SSH lands in.
func runInPillar(t *WithT, device *evetest.EdgeDevice, cmd string) string {
	stdout, stderr, err := device.RunShellScript(
		"eve exec pillar "+cmd, shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(),
		"%q failed on the device (stderr: %s)", cmd, stderr)
	return stdout
}

// vaultMgmtPortConfig is the smallest configuration this test can run under: a
// single DHCP management port, no network instances and no applications, so the
// next subtest's config reset has nothing to wait for.
func vaultMgmtPortConfig() *evetest.EdgeDeviceConfig {
	devConfig := evetest.NewEdgeDeviceConfig(devName)
	dhcpNet := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
		NetworkType: evecommon.NetworkType_V4Only,
	})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   dhcpNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	return devConfig
}

// configPartitionScript returns a shell script that writes content into name
// on the CONFIG partition, or removes name when content is empty.
func configPartitionScript(name, content string) string {
	op := fmt.Sprintf(`printf %%s '%s' > "$M/%s"`, content, name)
	if content == "" {
		op = fmt.Sprintf(`rm -f "$M/%s"`, name)
	}
	return fmt.Sprintf(`set -u
CFGP=$(findfs PARTLABEL=CONFIG) || { echo "FAIL: no CONFIG partition"; exit 1; }
M=/tmp/evetest-cfg-rw; mkdir -p "$M"
mount -t vfat -o rw,iocharset=iso8859-1 "$CFGP" "$M" || { echo "FAIL: could not mount CONFIG"; exit 1; }
rc=1
%s && sync && rc=0
umount "$M"; rmdir "$M"
[ $rc = 0 ] && echo DONE`, op)
}

// writeConfigPartitionFile writes content into name on the CONFIG partition, or
// removes name when content is empty.
//
// The running /config is a read-only RAM copy of the partition made at boot, so
// the change takes effect on the next boot. measure-config then hashes every
// file under /config into PCR14, which the vault key is sealed against, so any
// change made here makes the next boot's local TPM unseal fail.
func writeConfigPartitionFile(t *WithT, device *evetest.EdgeDevice,
	name, content string) {
	out, stderr, err := device.RunShellScript(
		configPartitionScript(name, content), shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(),
		"changing %s on the CONFIG partition failed:\n%s%s", name, out, stderr)
	t.Expect(out).To(ContainSubstring("DONE"),
		"changing %s on the CONFIG partition failed:\n%s%s", name, out, stderr)
}

// pathExists reports whether path exists in the pillar container.
func pathExists(t *WithT, device *evetest.EdgeDevice, path string) bool {
	out := runInPillar(t, device,
		"sh -c 'if test -e "+path+"; then echo yes; else echo no; fi'")
	return strings.TrimSpace(out) == "yes"
}

// vaultmgrLogTimeout bounds how long a vaultmgr record takes to reach the
// controller. The device uploads its log backlog within seconds of booting, but
// records are batched, which has delayed them by up to about 40s.
const vaultmgrLogTimeout = 5 * time.Minute

// waitForVaultmgrLog waits until the controller has received a vaultmgr record
// containing substr and logged at or after since, and returns it. since is
// compared with the device's timestamps, so it relies on the host and device
// clocks agreeing, as RequestReboot does.
func waitForVaultmgrLog(t *WithT, device *evetest.EdgeDevice, substr string,
	since time.Time, description string) evetest.LogMsg {
	match := evetest.LogMsgMatch{
		Source:          "vaultmgr",
		MsgHasSubstring: substr,
		NotBefore:       since,
	}
	// Subscribe before reading what the controller already has, so that no
	// record arriving in between is missed.
	logs, stop := device.WatchLogs(match)
	defer stop()
	if received := device.GetLogs(match); len(received) > 0 {
		return received[0]
	}
	var msg evetest.LogMsg
	t.Eventually(logs, vaultmgrLogTimeout).Should(Receive(&msg),
		"%s (no vaultmgr log record containing %q logged since %s)",
		description, substr, since.Format(time.RFC3339))
	return msg
}

// defaultVaultInfo returns what the device info reports about the default
// vault, or nil if it reports nothing about it.
func defaultVaultInfo(devInfo *eveinfo.ZInfoDevice) *eveinfo.VaultInfo {
	for _, vault := range devInfo.GetDataSecAtRestInfo().GetVaultList() {
		if vault.GetName() == pillartypes.DefaultVaultName {
			return vault
		}
	}
	return nil
}

// expectVaultReported waits until the device reports the default vault with
// the given status and unlock method.
func expectVaultReported(t *WithT, device *evetest.EdgeDevice,
	status eveinfo.DataSecAtRestStatus, method eveinfo.VaultUnlockMethod,
	when string) {
	matches := func(devInfo *eveinfo.ZInfoDevice) bool {
		vault := defaultVaultInfo(devInfo)
		return vault != nil && vault.GetStatus() == status &&
			vault.GetUnlockMethod() == method
	}
	// Subscribe before reading the latest report, so that no report in
	// between is missed.
	updates, stop := device.WatchDeviceInfo()
	defer stop()
	if matches(device.GetDeviceInfo()) {
		return
	}
	t.Eventually(updates, vaultOpenTimeout).Should(Receive(
		matchers.SatisfyPredicate(
			fmt.Sprintf("Device reports the vault %s and unlocked by %s %s",
				status, method, when),
			matches)),
		"last reported vault: %v", defaultVaultInfo(device.GetDeviceInfo()))
}

// waitForEscrowThisBoot waits until the device reports its attestation
// complete on the current boot. The device escrows its vault key as the last
// step of attestation, so from then on the controller holds the key of this
// boot and the device will not send it again until it reboots. Until then, a
// key removed from the controller is put back by the pending escrow.
func waitForEscrowThisBoot(t *WithT, device *evetest.EdgeDevice) {
	// Subscribe before reading the latest report, so that no report in
	// between is missed.
	updates, stop := device.WatchDeviceInfo()
	defer stop()
	latest := device.GetDeviceInfo()
	t.Expect(latest.GetBootTime().IsValid()).To(BeTrue(),
		"the device reports no boot time")
	bootTime := latest.GetBootTime().AsTime()
	matches := func(devInfo *eveinfo.ZInfoDevice) bool {
		return devInfo.GetBootTime().AsTime().Equal(bootTime) &&
			devInfo.GetAttestationInfo().GetState() ==
				eveinfo.AttestationState_ATTESTATION_STATE_COMPLETE
	}
	if matches(latest) {
		return
	}
	t.Eventually(updates, vaultOpenTimeout).Should(Receive(
		matchers.SatisfyPredicate(
			"Device reports attestation (and with it the vault key escrow) "+
				"complete on this boot",
			matches)),
		"last reported attestation: %v",
		device.GetDeviceInfo().GetAttestationInfo())
}
