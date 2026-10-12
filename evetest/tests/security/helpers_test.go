// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Shared constants and helpers for the device-security tests.

package security

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	uuid "github.com/satori/go.uuid"

	evecerts "github.com/lf-edge/eve-api/go/certs"
	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	evemetrics "github.com/lf-edge/eve-api/go/metrics"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

const (
	devName = "edge-dev"

	// General-purpose test container image (ships sshd).
	ubuntuCtrImage = "lfedge/evetest-ubuntu-ctr"
	ubuntuCtrTag   = "1.1"

	niDisplayName = "local-ni"
	niSubnet      = "10.11.12.0/24"
	niGateway     = "10.11.12.1"

	// EVE turns plain "key=value" user data into environment variables of the
	// container's init process, so finding it there proves the block was decrypted.
	userDataMarkerKey = "EVETEST_CERT_ROTATION_MARKER"

	appRunningTimeout = 10 * time.Minute

	appMarkerReadTimeout = 5 * time.Minute

	appSSHTimeout = 20 * time.Second

	controllerCertTimeout = 3 * time.Minute

	// The framework lowers the metric publishing interval to 20s.
	cipherMetricsTimeout = 2 * time.Minute

	pollingInterval = 5 * time.Second
)

// Credentials baked into the evetest-ubuntu-ctr image.
var appAuth = evetest.UsernamePasswordAuth{
	Username: "root",
	Password: "testpassword",
}

// addLocalNI adds the network instance shared by this package's applications.
func addLocalNI(devConfig *evetest.EdgeDeviceConfig) uuid.UUID {
	return devConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName: niDisplayName,
		Port:        "ethernet0",
		Subnet:      evetest.IPSubnet(niSubnet),
		DHCPRange: pillartypes.IPRange{
			Start: evetest.IPAddress("10.11.12.2"),
			End:   evetest.IPAddress("10.11.12.254"),
		},
		Gateway: evetest.IPAddress(niGateway),
		MTU:     1500,
	})
}

// deployEncryptedUserDataApp adds a container application whose user data is
// delivered inside a CipherBlock (encrypted against the controller's current ECDH
// certificate). sshFwdPort must be unique: it identifies the application's sshd.
func deployEncryptedUserDataApp(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, niUUID uuid.UUID, appName string,
	sshFwdPort uint16, marker string) uuid.UUID {

	appUUID := devConfig.AddApplication(evetest.ApplicationInstanceConfig{
		DisplayName: appName,
		Activate:    true,
		Image: evetest.DockerContainer{
			ImageName: ubuntuCtrImage,
			Tag:       ubuntuCtrTag,
		},
		VirtualizationMode: eveconfig.VmMode_HVM, // PV does not work in xen
		CPUs:               1,
		MemoryBytes:        512 * evetest.MiB,
		NetworkAdapters: []evetest.AppNetworkAdapter{
			evetest.VirtualNetworkAdapter{
				LogicalLabel:        "vif0",
				NetworkInstanceUUID: niUUID,
				PortFwdRules: []evetest.PortFwdRule{
					{
						Protocol:     evetest.NetworkProtocolTCP,
						EdgeNodePort: sshFwdPort,
						AppPort:      22,
					},
				},
				ACLAllowRules: []evetest.ACLAllowRule{
					{
						Protocol:     evetest.NetworkProtocolAny,
						RemoteSubnet: evetest.IPSubnet("0.0.0.0/0"),
					},
				},
			},
		},
		// EVE base64-decodes user data on the object-encrypted path too.
		UserData: base64.StdEncoding.EncodeToString(
			[]byte(userDataMarkerKey + "=" + marker + "\n")),
	})
	device.ApplyConfig(devConfig, true, true)
	device.WaitUntilAppIsRunning(appUUID, appRunningTimeout)
	assertUserDataDecrypted(t, device, appUUID, marker)
	return appUUID
}

// assertUserDataDecrypted asserts that the container's init-process environment
// carries the marker from the object-encrypted user data. /proc/1/environ rather
// than the session environment, which sshd sanitizes. Retried as a whole: RUNNING
// only means the domain was created, sshd needs longer, and the port-forward can
// fail transiently.
func assertUserDataDecrypted(t *WithT, device *evetest.EdgeDevice,
	appUUID uuid.UUID, marker string) {

	evetest.Logger().Infof("Reading back the user-data marker of app %q...", appUUID)
	t.Eventually(func(g Gomega) {
		environ, _, err := device.RunShellScriptInsideApp(appUUID, appAuth,
			"tr '\\0' '\\n' < /proc/1/environ", appSSHTimeout, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(strings.Split(environ, "\n")).To(
			ContainElement(userDataMarkerKey+"="+marker),
			"the application's object-encrypted user data was not decrypted")
	}, appMarkerReadTimeout, pollingInterval).Should(Succeed())
}

// assertDeviceHasControllerCert reads EVE's ephemeral (/run) ControllerCert
// publication and so requires EVE >= 16.9.3, where the topic stopped being
// persisted; on older builds it fails as if the device held no certificate.
func assertDeviceHasControllerCert(t *WithT, device *evetest.EdgeDevice,
	certType evecerts.ZCertType, expectedCertPEM []byte) {

	device.WaitUntilHasControllerCert(certType, expectedCertPEM,
		controllerCertTimeout)
}

// assertCipherDecryptionSucceeded checks domainmgr's cipher counters in a
// DeviceMetric published after this call. This is the only assertion in these
// tests that fails when decryption silently does nothing: a failed decrypt leaves
// no error on the cipher block, none on the application, and boots it with an
// empty environment -- but it does increment these counters.
//
// Tc carries only the non-zero counters, and none may be non-zero: domainmgr
// enters the cipher path only for applications carrying user data, which the
// framework always encrypts once onboarded, so even CIPHER_ERROR_NO_CIPHER is a
// failure here.
func assertCipherDecryptionSucceeded(t *WithT, device *evetest.EdgeDevice) {
	metricUpdates, stopMetricWatch := device.WatchDeviceMetrics()
	defer stopMetricWatch()
	evetest.Logger().Infof("Waiting for domainmgr cipher metrics...")
	var cipherMetric *evemetrics.CipherMetric
	t.Eventually(metricUpdates, cipherMetricsTimeout).Should(
		Receive(matchers.SatisfyPredicate(
			"Device reports cipher metrics for domainmgr",
			func(dm *evemetrics.DeviceMetric) bool {
				for _, cm := range dm.GetCipher() {
					if cm.GetAgentName() == "domainmgr" {
						cipherMetric = cm
						return true
					}
				}
				return false
			})))
	t.Expect(cipherMetric.GetSuccessCount()).To(BeNumerically(">", 0),
		"domainmgr did not decrypt a single cipher block")
	t.Expect(cipherMetric.GetFailureCount()).To(BeZero())
	t.Expect(cipherMetric.GetTc()).To(BeEmpty(),
		"domainmgr recorded cipher errors: %v", cipherMetric.GetTc())
}

// appBootTime returns the boot time the controller reports for the application.
// EVE stamps it anew on every domain create, so unlike liveness it tells a
// recreated application apart from an undisturbed one.
func appBootTime(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID) time.Time {
	info := device.GetAppInfo(appUUID)
	t.Expect(info).ToNot(BeNil())
	t.Expect(info.GetBootTime().IsValid()).To(BeTrue(),
		"the device reports no boot time for application %v", appUUID)
	return info.GetBootTime().AsTime()
}

// hostCommandTimeout bounds a short command run on the device over SSH.
const hostCommandTimeout = 20 * time.Second

const (
	// gettyChangeTimeout bounds how long the device gets to open or close its
	// console after a configuration change or a boot.
	gettyChangeTimeout = 3 * time.Minute
	// consoleClosedWindow is how long after the device is back from a reboot
	// its console must stay closed. GHSA-88c8-jj7f-grqq opened it as soon as
	// domainmgr received the global configuration, well within a minute of
	// pillar starting.
	consoleClosedWindow = time.Minute
)

// mgmtPortConfig is the smallest configuration these tests can run under: a
// single DHCP management port, no network instances and no applications, so the
// next test's config reset has nothing to wait for.
func mgmtPortConfig() *evetest.EdgeDeviceConfig {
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

// consoleDefaultConfig builds the single-management-port configuration with
// debug.enable.console deliberately left out (the framework normally sets it
// to true), so that the controller's default decides. debug.enable.usb and
// debug.enable.vga are not set either.
func consoleDefaultConfig() *evetest.EdgeDeviceConfig {
	devConfig := mgmtPortConfig()
	devConfig.UnsetConfigProperty(pillartypes.ConsoleAccess)
	return devConfig
}

// expectConsoleClosed waits until no getty loop is running on the device.
func expectConsoleClosed(t *WithT, device *evetest.EdgeDevice, reason string) {
	t.Eventually(gettyLoopCount(device), gettyChangeTimeout, pollingInterval).
		Should(BeZero(), reason)
}

// expectConsoleOpen waits until a getty loop is running on the device.
func expectConsoleOpen(t *WithT, device *evetest.EdgeDevice, reason string) {
	t.Eventually(gettyLoopCount(device), gettyChangeTimeout, pollingInterval).
		Should(BeNumerically(">", 0), reason)
}

// expectConsoleStaysClosed checks for consoleClosedWindow that no getty loop
// appears on the device.
func expectConsoleStaysClosed(t *WithT, device *evetest.EdgeDevice, reason string) {
	t.Consistently(gettyLoopCount(device), consoleClosedWindow, pollingInterval).
		Should(BeZero(), reason)
}

// rebootDevice reboots the device through its configuration (which leaves the
// configuration items untouched) and waits until it is reachable over SSH
// again.
func rebootDevice(t *WithT, device *evetest.EdgeDevice) {
	evetest.Logger().Infof("Rebooting the device...")
	device.RequestReboot(true)
	t.Eventually(sshReachable(device), gettyChangeTimeout, pollingInterval).
		Should(BeTrue(), "device not reachable over SSH after the reboot")
}

// gettyLoopCount counts the rungetty.sh loops alive on the device, one per
// console it serves a root autologin on: what domainmgr starts for
// debug.enable.console=true and stops for false, and what /etc/init.d/001-getty
// starts when getty is on the kernel command line. The device's SSH access
// (debug.enable.ssh) is unaffected by the console setting.
func gettyLoopCount(device *evetest.EdgeDevice) func() (int, error) {
	return func() (int, error) {
		// The [r] keeps pgrep from matching the shell running this pipeline.
		out, _, err := device.RunShellScript(
			"pgrep -f '[r]ungetty\\.sh' | wc -l", hostCommandTimeout, 0)
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(out))
	}
}

// sshReachable reports whether the device answers a trivial command over SSH.
func sshReachable(device *evetest.EdgeDevice) func() bool {
	return func() bool {
		_, _, err := device.RunShellScript("true", hostCommandTimeout, 0)
		return err == nil
	}
}

// consoleOutputLength returns how much serial console output the device has
// produced so far, so that a later check can look at newer output only, or -1
// when the console output is not available.
func consoleOutputLength(device *evetest.EdgeDevice) int {
	out, err := device.ConsoleOutput()
	if err != nil {
		evetest.Logger().Warnf("Console output unavailable: %v", err)
		return -1
	}
	return len(out)
}

// gettyStartedOnConsole is what rungetty.sh prints on a console right before
// serving a login on it.
const gettyStartedOnConsole = "getty: starting getty for"

// expectGettyOnConsole checks whether the serial console output produced since
// the given offset (see consoleOutputLength) shows a getty being started on the
// console. The console log is best-effort: when it is unavailable the check is
// skipped with a warning.
func expectGettyOnConsole(t *WithT, device *evetest.EdgeDevice, since int,
	expected bool) {
	if since < 0 {
		return
	}
	out, err := device.ConsoleOutput()
	if err != nil {
		evetest.Logger().Warnf("Console output unavailable, skipping the console check: %v", err)
		return
	}
	if since > len(out) {
		since = 0
	}
	if expected {
		t.Expect(out[since:]).To(ContainSubstring(gettyStartedOnConsole),
			"no getty was started on the serial console")
	} else {
		t.Expect(out[since:]).ToNot(ContainSubstring(gettyStartedOnConsole),
			"a getty was started on the serial console")
	}
}

// withConsoleAccess returns a copy of the configuration with debug.enable.console
// set explicitly.
func withConsoleAccess(base *evetest.EdgeDeviceConfig,
	enabled bool) *evetest.EdgeDeviceConfig {
	devConfig := base.Clone()
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueBool(pillartypes.ConsoleAccess, enabled)
	devConfig.SetConfigProperties(cfgProps)
	return devConfig
}

// singleMgmtPortWithLocalNI builds and applies the device configuration shared by
// the certificate rotation tests.
func singleMgmtPortWithLocalNI(device *evetest.EdgeDevice,
	hypervisor evetest.Hypervisor) (*evetest.EdgeDeviceConfig, uuid.UUID) {

	devConfig := evetest.NewEdgeDeviceConfig(devName)

	// Pin the periodic /certs refetch to EVE's 24h default, so the fast trigger is
	// the only path that can satisfy these tests.
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.CertInterval, 86400)
	devConfig.SetConfigProperties(cfgProps)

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
	device.ApplyConfig(devConfig, true, true)
	if hypervisor == evetest.HypervisorKubevirt {
		device.WaitForClusterNodeIsReady(20 * time.Minute)
	}
	return devConfig, addLocalNI(devConfig)
}

// deleteAppAndWait removes the application and blocks until the device reports the
// instance gone, so teardown cannot race the next test's device-config reset.
func deleteAppAndWait(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, appUUID uuid.UUID) {
	const timeout = 5 * time.Minute
	appUpdates, stopAppWatch := device.WatchAppInfo(appUUID)
	defer stopAppWatch()
	devConfig.DeleteApplication(appUUID)
	device.ApplyConfig(devConfig, false, false)
	t.Eventually(appUpdates, timeout).Should(Receive(matchers.SatisfyPredicate(
		"Application instance is deleted",
		func(info *eveinfo.ZInfoApp) bool {
			return info.GetState() == eveinfo.ZSwState_INVALID
		})))
}
