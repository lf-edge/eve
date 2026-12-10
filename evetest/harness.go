// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	evecerts "github.com/lf-edge/eve-api/go/certs"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest/constants"
	"github.com/lf-edge/eve/evetest/controller"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/lf-edge/eve/evetest/instances"
	"github.com/lf-edge/eve/evetest/logger"
	"github.com/lf-edge/eve/evetest/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"github.com/vishvananda/netlink"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

const (
	// Timeout for establishing a connection to the Broker gRPC service.
	brokerConnectTimeout = 5 * time.Minute

	// Timeout for closing a broker connection, including tearing down
	// all resources associated with the client.
	brokerCloseTimeout = time.Minute

	// Interval between KeepAlive pings sent to the broker. This is what keeps
	// the underlying gRPC connection from going idle -- some network paths
	// between the evetest container and a remote broker (e.g. NAT/firewalls)
	// silently drop a TCP connection that's been quiet for less than a
	// minute, even mid-RPC (surfacing later as a "connection reset by peer" on
	// whichever call/stream tries to use it next). Kept well under that.
	brokerKeepAlivePingInterval = 15 * time.Second

	// brokerBuildImageTimeout bounds a BuildImage call. It covers not only this
	// client's own image build but also waiting for another client's in-flight
	// build of a shared EVE image template, so it is deliberately generous.
	brokerBuildImageTimeout = 20 * time.Minute

	// Timeout for uploading an EVE Docker image to the broker.
	brokerPushEVEImageTimeout = 10 * time.Minute

	// Timeout for the broker to set up requested devices.
	// This includes building a disk image for every requested EVE device
	// (with the libvirt provider, a multi-device cluster can spend well over
	// a minute per device on this alone), starting the SDN VM and waiting
	// for it to acquire IP addresses via DHCP. On a busy host, the Proxmox
	// provider may also retry the create of the SDN VM, and then of the EVE
	// VMs, for up to 5 minutes each.
	brokerSetupDevicesTimeout = 20 * time.Minute

	// Timeouts for powering an EVE VM on, off, or rebooting it (not for waiting
	// for it to boot). The broker RPC returns once the provider confirms the
	// new power state. On Proxmox that is a task which can wait a minute on a
	// busy host (e.g. for a storage lock held by a parallel VM create), and the
	// broker retries a failed one for up to 3 minutes, so 1 minute is not
	// enough.
	brokerPowerOnEVEDeviceTimeout  = 5 * time.Minute
	brokerPowerOffEVEDeviceTimeout = 5 * time.Minute
	// Editing a disk rewrites megabytes through qemu-img/qemu-io on a
	// possibly busy host.
	brokerEditDeviceDiskTimeout = 5 * time.Minute
	// brokerExecuteQMPTimeout bounds one QMP command, including the SSH and QMP
	// connection setup the proxmox provider may have to do first.
	brokerExecuteQMPTimeout = time.Minute
	// brokerScratchImageTimeout bounds creating or deleting a scratch image,
	// which on proxmox uploads up to 1 GiB to the PVE host, retrying a failed
	// upload for up to 5 minutes.
	brokerScratchImageTimeout = 7 * time.Minute

	// Timeout for triggering an EVE VM reboot (not for waiting for it to
	// boot). See brokerPowerOnEVEDeviceTimeout.
	brokerRebootEVEDeviceTimeout = 5 * time.Minute

	// Timeout for retrieving the full console output for a single EVE device.
	brokerGetConsoleOutputTimeout = 30 * time.Second

	// Timeout for attaching to an EVE device's console and relaying keystrokes.
	brokerConsoleInputTimeout = 30 * time.Second

	// Timeout for a device to boot and complete onboarding to the controller.
	deviceOnboardTimeout = 10 * time.Minute

	// Timeout for a device to attest (or at least to publish its certificates).
	deviceAttestTimeout = 5 * time.Minute

	// Timeout for a device to fetch the latest configuration from Adam.
	deviceApplyConfigTimeout = 2 * time.Minute

	// Timeout for a device to pick up a rotated controller certificate: notice
	// the changed controllercert_confighash in a config response, refetch /certs
	// and republish ControllerCert. Generous because a single failed fetch is
	// never re-triggered by config and recovery then falls to zedagent's
	// post-failure retry, which waits shortTime=120s.
	deviceCertRefetchTimeout = 5 * time.Minute

	// Polling interval while waiting for a controller certificate to appear on
	// a device.
	deviceCertPollInterval = 5 * time.Second

	// Timeout for a device to be removed from the Adam controller.
	deviceRemoveTimeout = 20 * time.Second

	// Timeout for EVE device to perform reboot.
	deviceRebootTimeout = 5 * time.Minute

	// Timeout for establishing a connection to the SDN gRPC service.
	sdnConnectTimeout = 5 * time.Minute

	// Timeout for SDN to test Internet connectivity.
	sdnTestInternetConnTimeout = time.Minute

	// How long, and how often, a failed Internet connectivity test is
	// repeated before the test that needs it is skipped. With the proxmox
	// provider, the DNS/DHCP server of the SDN uplink (dnsmasq of the evetest
	// SDN zone on the Proxmox host) is restarted on every SDN apply, and is
	// then down for a few seconds.
	sdnTestInternetConnRetryWindow = 30 * time.Second
	sdnTestInternetConnRetryDelay  = 3 * time.Second

	// Timeout for updating the SDN network model.
	sdnApplyNetModelTimeout = time.Minute

	// Timeout for submitting device configuration to Adam.
	adamApplyConfigTimeout = 20 * time.Second

	// Timeout for fetching all device logs.
	gatherLogsTimeout = 1 * time.Minute

	// Timeout for fetching all published device info messages.
	gatherInfoMsgsTimeout = 1 * time.Minute

	// Timeout for fetching all published device metrics messages.
	gatherMetricsMsgsTimeout = 1 * time.Minute

	// Timeout for automatically running collect-info.sh on an EVE device and
	// downloading the tarball. This does not apply to `evetest eve collect-info`,
	// where the user controls command termination.
	collectInfoTimeout = 5 * time.Minute

	// Timeout for collecting Go coverage profiles from a single EVE device,
	// including signalling zedbox, waiting for files to appear, and SCP transfer.
	collectCoverageTimeout = 2 * time.Minute

	// Timeout for SSH commands executed on the EVE device that are expected
	// to finish quickly.
	quickSSHCommandTimeout = 5 * time.Second

	// Timeout for one kubectl command on the device (see
	// EdgeDevice.KubectlListNames). Longer than a quick SSH command: `eve exec`
	// enters the kube container first, and a settling node answers slowly.
	kubectlCommandTimeout = 20 * time.Second

	// Timeout for flushing the device's filesystem caches
	// (see EdgeDevice.SyncDisks). Far more generous than a quick SSH command:
	// a sync issued right after an app's image layers were unpacked has tens
	// of megabytes of dirty pages to write back.
	syncDisksTimeout = time.Minute

	// Timeout for file transfers from the EVE device initiated by tests
	// (see EdgeDevice.ReadFile).
	// These transfers are expected to involve reasonably sized files, not
	// extremely large datasets, but may still take longer than quick SSH
	// commands due to network latency or device load.
	fileTransferTimeout = time.Minute

	// If download progress does not advance for this long, WaitUntilAppIsRunning fails.
	// downloadStalledTimeout bounds how long an app may sit in
	// DOWNLOAD_STARTED without any observable progress. Generous on purpose:
	// for a container-registry pull EVE reports 0/0 bytes throughout (the
	// downloader's resp.Progress() carries no size for OCI blobs), so the only
	// liveness signals the controller ever sees are volume state changes and
	// the occasional per-blob update. A minute here failed healthy pulls of
	// images that were still downloading minutes later.
	downloadStalledTimeout = 5 * time.Minute

	// Timeout for pulling an EVE docker image and extracting its rootfs.
	eveImagePullTimeout = 15 * time.Minute

	// Timeout for an EVE device to complete an OS upgrade (download, install, reboot,
	// complete the testing period, and mark the new partition as active).
	eveUpgradeTimeout = 20 * time.Minute

	// staleImageCacheRetention is how long an img-cache-* directory is kept
	// before being swept as stale (see removeStaleImageCacheDirs). Each
	// harness process gets its own such directory, created in Init and
	// removed in Close; a container killed before Close runs (SIGKILL,
	// `docker stop` without a graceful shutdown) skips that cleanup and
	// leaks it otherwise. A generous margin over any realistic single test
	// or suite run, so it never races a run still legitimately in progress
	// under a different img-cache dir.
	staleImageCacheRetention = 3 * 24 * time.Hour
)

const (
	controllerIntfName = "controller"
	imgServerIntfName  = "img-server"
	imgServerPort      = 80
	// imgServerSFTPPort is the default SFTP port (22), matching the port
	// SFTPStorage assumes when ServerPort is left unset.
	imgServerSFTPPort = 22
	// imgServerHTTPSPort is the default HTTPS port (443), matching the port
	// HTTPStorage assumes when UseHTTPS is set and ServerPort is left unset.
	imgServerHTTPSPort = 443
	// imgServerTFTPPort is the standard TFTP port (69). Unlike the other
	// image server ports, this one is not just a convention: TFTP clients
	// (PXE ROMs, iPXE) always use port 69, it is not configurable via DHCP.
	imgServerTFTPPort = 69

	sdnTunName = "sdn-tun"
	sdnTunMTU  = 1500
)

// Used as constants.
var (
	// IPv4 addressing for the controller and the SDN tunnel uses subnets from
	// 240.0.0.0/4. This address space is reserved for future use and is not
	// routable on the public Internet. Using it avoids conflicts with commonly
	// used private IPv4 ranges (RFC 1918) that may already be present on the host
	// or within test environments.
	//
	// For IPv6, randomly generated Unique Local Address (ULA) subnets are used.
	// The probability of collisions with other ULA prefixes used across EVE
	// tests or on the host system is negligibly small.
	sdnTunContainerIPv4 = net.ParseIP("250.250.250.1").To4()
	sdnTunVMIPv4        = net.ParseIP("250.250.250.2").To4()

	sdnTunContainerIPv6 = net.ParseIP("fdd8:bec2:f2b1:1000::1").To16()
	sdnTunVMIPv6        = net.ParseIP("fdd8:bec2:f2b1:1000::2").To16()

	controllerIPv4 = net.ParseIP("245.245.245.245").To4()
	controllerIPv6 = net.ParseIP("fd24:1ac2:e355::1").To16()

	imgServerIPv4 = net.ParseIP("244.244.244.244").To4()
)

const (
	sdnTunIPv4Prefix = "/30"
	sdnTunIPv6Prefix = "/64"
)

// TestHarness is the central runtime state for executing tests and test suites.
// It owns the gRPC server lifecycle and tracks the currently executing test
// and optional test-suite context.
type TestHarness struct {
	api.UnimplementedEvetestServer

	t           *T
	log         *logrus.Logger
	userLog     *logrus.Logger
	brokerLog   *logrus.Logger
	colorOutput bool

	artifactDir string

	dockerIntf    string // typically eth0
	dockerIntfIdx int
	dockerGwIPv4  net.IP
	dockerGwIPv6  net.IP

	// Test being executed
	testM sync.Mutex
	test  testState
	suite *testSuiteState // nil if running a single test

	// ipv6OnlyRegistryMirrors is set for the currently running test from its
	// RequireIPv6OnlyRegistryMirrors requirement (or false if not declared;
	// reset on every Setup() call so it never leaks into the next test).
	ipv6OnlyRegistryMirrors bool

	// skipRegistryMirrors is set for the currently running test from its
	// RequireDirectRegistryPulls requirement (or false if not declared;
	// reset on every Setup() call so it never leaks into the next test).
	skipRegistryMirrors bool

	// expectSetupFailure makes setupEVEDevices record the broker's
	// SetupDevices error, and onboardEVEDevices the broker's PowerOnDevice
	// error (a network-boot install runs there), in setupFailure instead of
	// failing the test.
	// Set only for the duration of SetupExpectingFailure.
	expectSetupFailure bool
	setupFailure       error

	// Go routines management
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// gRPC server
	grpcServer *grpc.Server
	listener   net.Listener
	// unregisterInstance removes this instance from the CLI-visible registry.
	unregisterInstance func()

	// CA
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey

	// Onboarding certificate shared by every CreateFromScratchWithNetworkBoot
	// device in the current Setup() call (see prepareEVEDeviceForOnboarding).
	// Reset at the start of each non-reused Setup() call.
	netbootOnboardCert *x509.Certificate
	netbootOnboardKey  *ecdsa.PrivateKey

	// Broker
	brokerInContainer    bool
	brokerConn           *grpc.ClientConn
	brokerClient         api.BrokerClient
	brokerClientID       string
	brokerSupportedArchs []api.ArchType
	brokerCapabilities   []api.Capability

	// Controller
	adamClient   *controller.AdamClient
	adamStatusCh chan controller.AdamState
	// controllerFaults tells whether the controller runs behind the fault
	// injecting proxy; resolved once by Init, see InitOption.
	controllerFaults bool

	// Image server (HTTP file server serving EVE and app images).
	imgServerListener net.Listener
	imgServerDir      string // temp dir under $HOME/.evetest; removed in Close()
	// Requests received by the image server over HTTP and HTTPS (see
	// GetImageServerRequests).
	imgServerRequests imgServerRequestLog

	// SFTP listener serving the same imgServerDir as an alternate download
	// transport (see DsType_DsSFTP / SFTPStorage).
	sftpServerListener net.Listener

	// HTTPS listener serving the same imgServerDir as the plain HTTP image
	// server, over TLS with a certificate signed by the harness's own CA
	// (see DsType_DsHttps / HTTPStorage.UseHTTPS, GetCACertPEM).
	imgServerTLSListener net.Listener

	// TFTP listener serving the same imgServerDir, for devices network-booting
	// via iPXE/PXE (see DHCP.netboot_server_ip).
	tftpServerConn net.PacketConn

	// SDN
	sdnConn   *grpc.ClientConn
	sdnClient api.SDNClient

	// Tunnel between SDN and the evetest container
	sdnTunCtx    context.Context
	sdnTunCancel context.CancelFunc
	sdnTunWG     sync.WaitGroup
	sdnTunStream grpc.BidiStreamingClient[
		api.ConnectTunnelToSDNRequest, api.ConnectTunnelToSDNResponse]
	sdnTunIntf *os.File
	sdnTunIdx  int

	// Network model.
	netModelM sync.Mutex
	netModel  *api.NetworkModel

	// EVE devices
	devicesM      sync.Mutex
	devices       map[string]*deviceState // key: device name
	deviceStateCh chan deviceStateEvent

	// Checkpoint / Failure
	checkpointM        sync.Mutex
	pauseAtCheckpoint  string
	pausedAtCheckpoint string
	pauseOnFailure     bool
	pausedOnFailure    string
	// pauseLimit caps a single pause (zero: unlimited), see pauseLimitTimer.
	pauseLimit time.Duration
	// hasPausedOnFailure: has the current test already paused once on
	// failure (see T.fail)? Reset per test/subtest by Init.
	hasPausedOnFailure bool
	resume             chan struct{}
	exitCh             chan struct{}
	sigCh              chan os.Signal

	// prevTestFailed records whether the most recently completed test in the
	// same suite failed (or panicked). maybeReuseDevices consults and clears
	// it: a failed test may have left devices in a broken state that matching
	// requirements alone cannot detect (e.g. a botched network reconfiguration
	// or a wedged cluster join), so the next test must not reuse them even
	// though it would otherwise be eligible to.
	prevTestFailed bool
}

// testState contains per-test execution state, including parameter
// definitions, resolved parameter values, and initialization tracking.
type testState struct {
	// name is the name of the currently executing test or variant.
	name string

	// parentName is the underlying test function name (TestCase.Test in
	// RunTestSuite) a suite subtest variant was derived from; empty when
	// not running as a suite subtest.
	parentName string

	// paramDefs are the parameter definitions available to the test.
	paramDefs []TestParameterDefinition

	// paramVals are the concrete parameter values applied to the test.
	paramVals []TestParameterValue

	// Directory where artifacts specific to this test should be saved.
	artifactDir string

	// This channel is closed when the test is marked as failed.
	failedCh chan struct{}

	// initialized indicates whether Init has been called for this test.
	initialized bool

	// This is enabled after running RunTestSuite from inside the test.
	executedTestSuite bool
}

// testSuiteState contains shared state for a running test suite.
// It is nil when executing a standalone test.
type testSuiteState struct {
	// name is the name of the test suite.
	name string

	// paramDefs are parameter definitions shared across all tests in the suite.
	paramDefs []TestParameterDefinition
}

type deviceState struct {
	name        string
	requirement RequireEdgeDevice
	imageRef    *api.ImageRef
	imageName   string
	// liveImage is set only when EVETEST_EVE_LIVE_IMAGE selects a locally
	// built live.qcow2 in place of an EVE container image.
	liveImage *api.LiveImageRef
	// liveImageSource accompanies liveImage with the paths behind it, so a
	// broker sharing this filesystem installs the template by reading them
	// instead of taking an upload of bytes it can already see.
	liveImageSource *api.LocalLiveImageSource
	spec            *api.EVEDevice
	ID              uuid.UUID
	onboardCert     *x509.Certificate
	onboardKey      *ecdsa.PrivateKey
	ecdhCert        *x509.Certificate
	serial          string
	config          *EdgeDeviceConfig
	consoleInUse    bool
	// usbPorts assigns the ports of the hubs and drives the USB hot-plug
	// helpers plug into the device; guarded by TestHarness.devicesM.
	usbPorts usbPortAllocator
	// sshHost is the SSH server address last used for the device
	// (see withEVESSHHost); guarded by TestHarness.devicesM.
	sshHost string

	unsubscribeInfo    func()
	unsubscribeReq     func()
	unsubscribeMetrics func()
	lastRequestAt      time.Time
	state              api.EVEDeviceState
	interfaces         []*api.EVEInterfaceStatus

	// Active Watch* subscriptions that haven't been stopped yet.
	// Protected by devicesM.
	watcherUnsubs map[*func()]func()

	// Tracked app and network instance states, updated from info messages.
	// Protected by devicesM.
	// Key is the object UUID string; value is the last reported state.
	deployedApps map[string]eveinfo.ZSwState
	deployedNIs  map[string]eveinfo.ZNetworkInstanceState
	// Signaled whenever deployedApps or deployedNIs changes.
	deployCond *sync.Cond

	// lastProcessedConfigTs is the timestamp of the most recently processed config,
	// as reported by EVE in DeviceMetric.LastProcessedConfig.
	// Protected by devicesM.
	lastProcessedConfigTs time.Time
	// configAppliedCond is signaled whenever lastProcessedConfigTs is updated.
	// Protected by devicesM (used as the locker).
	configAppliedCond *sync.Cond

	// Reboot detection.
	// lastRestartCounter is the most recently observed ZInfoDevice.RestartCounter,
	// and haveRestartCounter whether any observation has arrived yet.
	// lastBootTime is the most recently observed BootTime from ZInfoDevice messages.
	// rebootCount is incremented by processDeviceStateEvents on each observed reboot.
	// expectedRebootCount is incremented by RequestReboot, SoftReboot, HardReboot, etc.
	lastRestartCounter  uint32
	haveRestartCounter  bool
	lastBootTime        time.Time
	rebootCount         int
	expectedRebootCount int
	// rebootAccountingOff suppresses the teardown reboot-count check for a
	// device whose reboots cannot be counted reliably, with the reason.
	rebootAccountingOff       bool
	rebootAccountingOffReason string

	// wasUpgraded is set to true once UpgradeEVE has applied an upgrade config.
	// Upgraded devices must not be reused across tests.
	wasUpgraded bool

	// inheritedCluster is set when the device is reused while its config
	// still holds the cluster block of a previous test, and cleared by the
	// current test's first ApplyConfig (see there).
	inheritedCluster bool

	// registryMirrors is the registry-mirror setup applied to the device when
	// it was set up (see applyK3sRegistryMirrorIfConfigured). Reuse keeps it.
	registryMirrors registryMirrorSetup
}

// Global test harness instance.
// It is initialized once per top-level test execution.
// Do not use directly, instead call getTestHarness().
var _globalTH *TestHarness

func getTestHarness() *TestHarness {
	if _globalTH == nil {
		panic(fmt.Sprintf("%s called before Init", utils.FuncNameFromStackTrace(1)))
	}
	return _globalTH
}

// removeStaleImageCacheDirs removes img-cache-* directories under
// imgCacheParent whose mtime is older than staleImageCacheRetention -- ones a
// prior harness process left behind by being killed before its own Close()
// could remove its img-cache dir. A directory's mtime advances every time a
// file is added inside it (i.e. every download served during that run), so an
// abandoned one simply stops advancing at whenever that run ended.
// Best-effort: failures only leave a stale directory for the next attempt.
func removeStaleImageCacheDirs(log *logrus.Logger, imgCacheParent string) {
	entries, err := os.ReadDir(imgCacheParent)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-staleImageCacheRetention)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "img-cache-") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		path := filepath.Join(imgCacheParent, e.Name())
		if err := os.RemoveAll(path); err != nil {
			log.Warnf("Failed to remove stale image cache dir %q: %v", path, err)
			continue
		}
		log.Infof("Removed stale image cache dir %q (older than %s)",
			path, staleImageCacheRetention)
	}
}

// prefixColor returns the given log-prefix color when colorized output is
// enabled, PrefixColorNone otherwise.
func (th *TestHarness) prefixColor(c logger.PrefixColor) logger.PrefixColor {
	if th.colorOutput {
		return c
	}
	return logger.PrefixColorNone
}

// InitOption customizes how Init sets up the test harness.
type InitOption func(*initOptions)

type initOptions struct {
	controllerFaults bool
	tags             []Tag
}

// Init initializes the test harness and must be called exactly once per test.
// When used inside a test suite, Init may be called multiple times, once per
// test case, but only a single harness instance will be created.
//
// Options only take effect for the Init call that creates the harness: a test
// that may run standalone passes the options it needs, and inside a suite the
// ones given to the suite's own Init apply.
func Init(t *testing.T, opts ...InitOption) *T {
	if _globalTH != nil {
		// Test harness already exists, meaning this test is likely running as part
		// of a test suite.
		th := _globalTH

		// If exit was requested (e.g. via CLI), skip all subsequent tests.
		select {
		case <-th.exitCh:
			t.Skip("Exit requested, skipping remaining tests")
		default:
		}

		// Every exit below unlocks testM first, because T.fail takes it too.
		th.testM.Lock()
		if th.test.initialized {
			th.testM.Unlock()
			th.t.Fatalf("Multiple Init calls detected")
		}

		if matched, skip := matchedSkipName(th.test.name, th.test.parentName); skip {
			th.testM.Unlock()
			t.Skipf("Skipping %q: listed in %s%s", matched,
				constants.EnvPrefix, constants.SkipEnv)
		}

		// EVETEST_RESTART_ONLY_FAILED: when running as part of a test suite
		// (never for a standalone test, since that never reaches this branch),
		// skip this subtest if it already passed in a previous run of the same
		// suite. There is no public API to make a test PASS without actually
		// returning from it, so the subtest is reported as SKIP rather than PASS;
		// that does not count as a failure for RunTestSuite's own bookkeeping either.
		if th.suite != nil {
			if passedAt, ok := th.previouslyPassedAt(th.suite.name, th.test.name); ok {
				th.testM.Unlock()
				t.Skipf(restartOnlyFailedSkipMsgTmpl,
					th.suite.name+"/"+th.test.name, passedAt)
			}
		}

		th.test.artifactDir = filepath.Join(th.artifactDir, th.test.name)
		if err := os.MkdirAll(th.test.artifactDir, 0o755); err != nil {
			th.testM.Unlock()
			th.t.Fatalf("failed to create directory for test artifacts: %v", err)
		}
		th.test.failedCh = make(chan struct{})
		th.checkpointM.Lock()
		th.hasPausedOnFailure = false
		th.checkpointM.Unlock()
		th.test.initialized = true
		th.t = &T{T: t, th: th}
		th.testM.Unlock()
		return th.t
	}

	constants.InitViperConfig()

	// Init is called directly from a TestXxx function, so this is a
	// standalone test's or suite's own name (a suite subtest's own
	// variant name is matched in the th.suite != nil branch above instead).
	testName := utils.FuncNameFromStackTrace(2)
	if matched, skip := matchedSkipName(testName); skip {
		t.Skipf("Skipping %q: listed in %s%s", matched,
			constants.EnvPrefix, constants.SkipEnv)
	}

	var initOpts initOptions
	for _, opt := range opts {
		opt(&initOpts)
	}

	th := &TestHarness{}
	_globalTH = th
	th.controllerFaults = resolveControllerFaults(initOpts.controllerFaults)
	th.t = &T{T: t, th: th}
	th.ctx, th.cancel = context.WithCancel(context.Background())
	th.artifactDir = viper.GetString(constants.InternalArtifactDirEnv)
	th.devices = make(map[string]*deviceState)
	th.deviceStateCh = make(chan deviceStateEvent, 64)
	th.pauseAtCheckpoint = viper.GetString(constants.PauseOnCheckpointEnv)
	th.pauseOnFailure = viper.GetBool(constants.PauseOnFailureEnv)
	th.pauseLimit = time.Duration(viper.GetInt(constants.PauseLimitEnv)) * time.Second
	th.resume = make(chan struct{})
	th.exitCh = make(chan struct{})
	th.sigCh = make(chan os.Signal, 1)
	signal.Notify(th.sigCh, syscall.SIGTERM, syscall.SIGINT)

	// Set the test name to the calling test function name.
	th.test.name = testName
	th.test.artifactDir = th.artifactDir
	if err := os.MkdirAll(th.test.artifactDir, 0o755); err != nil {
		th.t.Fatalf("failed to create directory for test artifacts: %v", err)
	}
	th.test.failedCh = make(chan struct{})
	th.hasPausedOnFailure = false // th isn't shared with other goroutines yet
	th.test.initialized = true

	// Setup logging
	logLevelStr := viper.GetString(constants.LogLevelEnv)
	logLevel, err := logrus.ParseLevel(logLevelStr)
	if err != nil {
		th.t.Fatalf("Failed to parse log level %q: %v", logLevelStr, err)
	}
	th.colorOutput = viper.GetBool(constants.ColorOutputEnv)
	th.log = logrus.New()
	th.log.SetFormatter(&logger.PrefixedFormatter{
		Prefix: "HARNESS ",
		Color:  th.prefixColor(logger.PrefixColorBlue),
	})
	th.log.SetLevel(logLevel)
	th.userLog = logrus.New()
	th.userLog.SetFormatter(&logger.PrefixedFormatter{
		Prefix: "TEST    ",
		Color:  th.prefixColor(logger.PrefixColorCyan),
	})
	th.userLog.SetLevel(logLevel)

	// Setup logging for logs coming from the broker.
	th.brokerLog = logrus.New()
	th.brokerLog.SetFormatter(&logger.PrefixedFormatter{
		Prefix: "BROKER  ",
		Color:  th.prefixColor(logger.PrefixColorPurple),
	})
	th.brokerLog.SetLevel(logLevel)

	// Determine the default IP gateway and the output interface name.
	gwIPv4, link, err := utils.GetDefaultGateway(netlink.FAMILY_V4)
	if err != nil {
		th.t.Fatalf("failed to get IPv4 default gateway: %v", err)
	}
	th.dockerIntf = link.Attrs().Name
	th.dockerIntfIdx = link.Attrs().Index
	th.dockerGwIPv4 = gwIPv4
	gwIPv6, _, err := utils.GetDefaultGateway(netlink.FAMILY_V6)
	if err != nil {
		// IPv6 connectivity is not available.
		// Just log warning and continue
		th.log.Warnf("failed to get IPv6 default gateway: %v", err)
	} else {
		th.dockerGwIPv6 = gwIPv6
	}

	// Generate CA root certificate.
	certDir := filepath.Join(th.artifactDir, "ca-cert")
	if err = os.MkdirAll(certDir, 0o755); err != nil {
		th.t.Fatalf("failed to create CA certificate directory: %v", err)
	}
	caCertPath := filepath.Join(certDir, "ca.pem")
	caKeyPath := filepath.Join(certDir, "ca-key.pem")
	th.caCert, th.caKey, err = utils.GenCARoot()
	if err != nil {
		th.t.Fatalf("failed to generate CA certificate/key: %v", err)
	}
	err = utils.OutputCertAndKey(th.caCert, th.caKey, caCertPath, caKeyPath)
	if err != nil {
		th.t.Fatalf("failed to output CA certificate/key: %v", err)
	}

	// Start TCP listener for the gRPC API.
	port := viper.GetInt(constants.APIPortEnv)
	listenAddr := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		th.t.Fatalf("Failed to start TCP listener: %v", err)
	}

	// Create and start gRPC server.
	server := grpc.NewServer()
	api.RegisterEvetestServer(server, th)

	th.grpcServer = server
	th.listener = listener

	th.log.Infof("Evetest gRPC server listening on %s", listenAddr)
	// Make the instance discoverable by the evetest CLI without it having to
	// know the API port.
	th.unregisterInstance, err = instances.Register(instances.Instance{
		Name:        viper.GetString(constants.TestNameEnv),
		Port:        port,
		Container:   viper.GetString(constants.ContainerNameEnv),
		ArtifactDir: th.artifactDir,
	})
	if err != nil {
		th.log.Warnf("failed to register the evetest instance: %v", err)
	}
	th.wg.Add(1)
	go func() {
		defer th.wg.Done()
		if err := server.Serve(listener); err != nil {
			th.log.Infof("Evetest gRPC server stopped: %v", err)
		}
	}()

	// Start the Adam controller, listening on a dedicated dummy interface.
	adamIPs := []net.IP{
		GetControllerIPv4(),
		GetControllerIPv6(),
	}
	adamIPNets := []net.IPNet{
		{IP: GetControllerIPv4(), Mask: net.CIDRMask(32, 32)},
		{IP: GetControllerIPv6(), Mask: net.CIDRMask(128, 128)},
	}
	th.adamStatusCh = make(chan controller.AdamState, 5)
	adamLog := th.log.WithField("component", "adam")
	err = utils.CreateDummyInterface(controllerIntfName, adamIPNets)
	if err != nil {
		th.t.Fatalf("failed to create controller interface: %v", err)
	}
	th.adamClient = controller.NewAdamClient(
		adamLog, th.artifactDir, GetControllerHostname(),
		adamIPs, GetControllerPort(), th.caCert, th.caKey, th.adamStatusCh)
	if th.controllerFaults {
		th.adamClient.EnableFaultInjection()
	}
	err = th.adamClient.Start()
	if err != nil {
		th.t.Fatalf("Failed to start Adam controller: %v", err)
	}
	th.wg.Add(1)
	go th.monitorAdam(adamLog)
	th.wg.Add(1)
	go th.processDeviceStateEvents()

	// Create the HTTP image server on a dedicated dummy interface.
	// The serving directory is a temp dir under EVETEST_HOME (= $HOME/.evetest on the
	// host), which is bind-mounted at the same path inside the container so that
	// Docker bind-mounts issued via RunDockerCommand resolve correctly on the host.
	imgCacheParent := viper.GetString(constants.HomeDirEnv)
	removeStaleImageCacheDirs(th.log, imgCacheParent)
	if err = os.MkdirAll(imgCacheParent, 0755); err != nil {
		th.t.Fatalf("failed to create image cache parent dir: %v", err)
	}
	th.imgServerDir, err = os.MkdirTemp(imgCacheParent, "img-cache-")
	if err != nil {
		th.t.Fatalf("failed to create image server directory: %v", err)
	}
	imgServerIPNets := []net.IPNet{
		{IP: GetImageServerIPv4(), Mask: net.CIDRMask(32, 32)},
	}
	err = utils.CreateDummyInterface(imgServerIntfName, imgServerIPNets)
	if err != nil {
		th.t.Fatalf("failed to create image server interface: %v", err)
	}
	imgServerMux := http.NewServeMux()
	// Registered before the file-serving "/" handler: EVE and app images
	// never happen to be named "v2", so the two handlers never collide, and
	// this lets EVE (or evetest itself) pull/push OCI content without it
	// having to already exist in a real, reachable registry (see
	// PushDockerImageToLocalRegistry).
	imgServerMux.Handle("/v2/", newLocalRegistryHandler(th.imgServerDir, th.log))
	imgServerMux.Handle("/", http.FileServer(http.Dir(th.imgServerDir)))
	imgServerHandler := th.imgServerRequests.record(imgServerMux)

	imgListenAddr := net.JoinHostPort(imgServerIPv4.String(), strconv.Itoa(imgServerPort))
	th.imgServerListener, err = net.Listen("tcp", imgListenAddr)
	if err != nil {
		th.t.Fatalf("failed to listen on image server address %s: %v", imgListenAddr, err)
	}
	go func() {
		_ = http.Serve(th.imgServerListener, imgServerHandler)
	}()
	th.log.Infof("Image server listening on http://%s/ (serving %s)", imgListenAddr, th.imgServerDir)

	// Start an HTTPS listener on the same interface and directory, using a
	// certificate signed by the harness's own CA (see GetCACertPEM) -- an
	// alternate download transport for tests that exercise DsType_DsHttps
	// (see HTTPStorage.UseHTTPS).
	imgServerCert, imgServerKey, err := utils.GenServerCertElliptic(
		th.caCert, th.caKey, big.NewInt(3), []net.IP{imgServerIPv4}, nil,
		"evetest image server")
	if err != nil {
		th.t.Fatalf("failed to generate image server TLS certificate: %v", err)
	}
	imgServerTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{imgServerCert.Raw},
			PrivateKey:  imgServerKey,
		}},
	}
	imgServerHTTPSAddr := net.JoinHostPort(
		imgServerIPv4.String(), strconv.Itoa(imgServerHTTPSPort))
	th.imgServerTLSListener, err = tls.Listen("tcp", imgServerHTTPSAddr, imgServerTLSConfig)
	if err != nil {
		th.t.Fatalf("failed to listen on image server HTTPS address %s: %v",
			imgServerHTTPSAddr, err)
	}
	go func() {
		_ = http.Serve(th.imgServerTLSListener, imgServerHandler)
	}()
	th.log.Infof("Image server listening on https://%s/ (serving %s)",
		imgServerHTTPSAddr, th.imgServerDir)
	th.log.Infof("OCI registry listening on https://%s/v2/ (serving %s)",
		imgServerHTTPSAddr, th.imgServerDir)

	// Start an SFTP server on the same image-server interface, serving the
	// same directory, as an alternate download transport for tests that
	// exercise DsType_DsSFTP (see SFTPStorage).
	sftpListenAddr := net.JoinHostPort(imgServerIPv4.String(), strconv.Itoa(imgServerSFTPPort))
	th.sftpServerListener, err = net.Listen("tcp", sftpListenAddr)
	if err != nil {
		th.t.Fatalf("failed to listen on SFTP server address %s: %v", sftpListenAddr, err)
	}
	go th.runSFTPServer(th.sftpServerListener, th.imgServerDir)
	th.log.Infof("SFTP server listening on sftp://%s/ (serving %s)", sftpListenAddr, th.imgServerDir)

	// Start a TFTP server on the same image-server interface, serving the
	// same directory, for devices network-booting via iPXE/PXE (see
	// DHCP.netboot_server_ip). TFTP always uses port 69 -- unlike the
	// other image-server ports, this is not a convention devices could be
	// told to use otherwise, real PXE ROMs/iPXE hardcode it.
	tftpListenAddr := net.JoinHostPort(imgServerIPv4.String(), strconv.Itoa(imgServerTFTPPort))
	tftpUDPAddr, err := net.ResolveUDPAddr("udp", tftpListenAddr)
	if err != nil {
		th.t.Fatalf("failed to resolve TFTP server address %s: %v", tftpListenAddr, err)
	}
	th.tftpServerConn, err = net.ListenUDP("udp", tftpUDPAddr)
	if err != nil {
		th.t.Fatalf("failed to listen on TFTP server address %s: %v", tftpListenAddr, err)
	}
	tftpServer := th.newImgServerTFTPServer()
	go func() {
		_ = tftpServer.Serve(th.tftpServerConn)
	}()
	th.log.Infof("TFTP server listening on udp://%s/ (serving %s)", tftpListenAddr, th.imgServerDir)

	// Create broker client.
	brokerAddr := viper.GetString(constants.BrokerAddressEnv)
	if brokerAddr == "" {
		th.log.Infof("Connecting to the broker running inside the container")
		brokerAddr = "localhost"
		th.brokerInContainer = true
	}
	brokerPort := strconv.Itoa(viper.GetInt(constants.BrokerPortEnv))
	brokerAddr = net.JoinHostPort(brokerAddr, brokerPort)
	// Note: no I/O is performed by grpc.NewClient, connection to broker
	// is established with the first RPC call, which is Connect() -- see below.
	th.brokerConn, err = grpc.NewClient(brokerAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		th.t.Fatalf("failed to create broker client: %v", err)
	}
	th.brokerClient = api.NewBrokerClient(th.brokerConn)

	// Connect to the broker.
	ctx, cancel := context.WithTimeout(th.ctx, brokerConnectTimeout)
	connectResp, err := th.brokerClient.Connect(ctx, &api.ConnectRequest{
		ClientInfo: utils.BrokerClientInfo(viper.GetString(constants.VersionEnv)),
	})
	cancel()
	if err != nil {
		th.t.Fatalf("failed to connect to the broker at %s: %v", brokerAddr, err)
	}
	th.brokerClientID = connectResp.ClientId
	th.brokerSupportedArchs = connectResp.SupportedArchs
	th.brokerCapabilities = connectResp.ProviderCapabilities
	th.log.Infof("Connected to broker at %s (client_id=%s, version=%s, archs=%v, capabilities=%v)",
		brokerAddr, th.brokerClientID, connectResp.BrokerVersion,
		th.brokerSupportedArchs, th.brokerCapabilities)

	// Apply broker-provided OCI registry mirrors, unless the user already
	// set the corresponding REGISTRY_MIRROR_* env var on this container.
	for _, m := range connectResp.RegistryMirrors {
		envVar, ok := constants.RegistryMirrorEnvVar(m.Registry)
		if !ok {
			continue
		}
		if os.Getenv(constants.EnvPrefix+envVar) != "" {
			th.log.Debugf("Ignoring broker-provided registry mirror for %s: "+
				"%s is already set", m.Registry, envVar)
			continue
		}
		urls := strings.Join(m.Urls, ",")
		viper.Set(envVar, urls)
		th.log.Infof("Applied broker-provided registry mirror for %s: %s", m.Registry, urls)
	}

	// Run broker keep-alive stream.
	th.wg.Add(1)
	go th.runBrokerKeepAlive()

	// Stream broker logs.
	th.wg.Add(1)
	go th.runBrokerLogStream()
	return th.t
}

// Close gracefully shuts down the test harness and releases all resources
// created during Init and Setup.
//
// If the test is running as part of a suite, Close performs no teardown and
// returns immediately, allowing shared resources (such as VMs and network
// infrastructure) to be reused by subsequent test cases.
//
// Otherwise, Close stops all background goroutines, shuts down the internal
// gRPC server, disconnects from the broker (triggering cleanup of all
// associated EVE and SDN devices), removes any SDN tunnel interfaces created
// by the test, and stops the Adam controller.
func Close() {
	panicErr := recover()
	th := getTestHarness()

	// Record whether this test failed so the next test's maybeReuseDevices
	// (called from within the next Setup()) knows not to reuse devices that
	// may have been left in a broken state.
	if !th.test.executedTestSuite {
		th.prevTestFailed = th.t.Failed() || panicErr != nil
	}

	// Unsubscribe any Watch* subscriptions that the test forgot to stop.
	th.devicesM.Lock()
	for _, devState := range th.devices {
		for key, unsub := range devState.watcherUnsubs {
			th.log.Warnf("Test forgot to stop a watcher for device %q, "+
				"unsubscribing automatically", devState.name)
			unsub()
			delete(devState.watcherUnsubs, key)
		}
	}
	th.devicesM.Unlock()

	// Check for unexpected or missing device reboots.
	// Skip when panicking (to avoid adding noise) or for the suite's own Close()
	// (subtests have already been checked; executedTestSuite is true then).
	if panicErr == nil && !th.test.executedTestSuite {
		th.checkRebootCounts()
	}

	// Collect artifacts (if requested by user) unless this is Close for a test suite.
	// (in which case the artifacts were already collected by Close of the last
	// executed test).
	collectArtifacts := viper.GetString(constants.ExternalArtifactDirEnv) != ""
	if collectArtifacts && !th.test.executedTestSuite {
		th.gatherLogsFromAllDevices()
		th.gatherConsoleOutputFromAllDevices()
		th.gatherInfoMsgsFromAllDevices()
		th.collectCoverageFromAllDevices()

		if th.suite != nil {
			// If running test-suite with the QEMU provider, copy QEMU artifacts
			// to the subtest directory.
			if st, err := os.Stat(th.qemuArtifactsDir()); err == nil && st.IsDir() {
				dst := filepath.Join(th.test.artifactDir, constants.QemuArtifactsDirname)
				if err = utils.CopyFolder(th.qemuArtifactsDir(), dst); err != nil {
					th.log.Warnf("Failed to copy QEMU artifacts to %s: %v", dst, err)
				}
			}
		}

		if th.t.Failed() || panicErr != nil {
			// If this test failed, collect diagnostic information from all devices
			// to aid troubleshooting.
			th.collectInfoFromAllDevices()
		}
	}

	if th.suite != nil {
		// When running as part of a test suite, resource teardown is deferred.
		// Shared resources (e.g., VMs) may be reused by subsequent test cases
		// within the same suite and must not be destroyed here.
		return
	}

	// Unsubscribe device state watchers.
	th.devicesM.Lock()
	th.unsubscribeDeviceWatchersLocked()
	th.devicesM.Unlock()

	// Stop all goroutines started inside Init().
	th.cancel()
	if th.grpcServer != nil {
		th.grpcServer.GracefulStop()
	}
	th.wg.Wait()

	if th.unregisterInstance != nil {
		th.unregisterInstance()
	}

	// Close the gRPC listener.
	if th.listener != nil {
		_ = th.listener.Close()
	}

	// Disconnect from the broker.
	// Broker will remove all devices (EVE and SDN) associated with the client session.
	ctx, cancel := context.WithTimeout(context.Background(), brokerCloseTimeout)
	_, err := th.brokerClient.Close(ctx,
		&api.CloseRequest{ClientId: th.brokerClientID})
	cancel()
	if err != nil {
		th.log.Warnf("Failed to close broker client: %v", err)
	}
	err = th.brokerConn.Close()
	if err != nil {
		th.log.Warnf("Failed to close broker connection: %v", err)
	} else {
		th.log.Infof("Closed broker connection")
	}

	// Stop the SFTP server.
	if th.sftpServerListener != nil {
		if err := th.sftpServerListener.Close(); err != nil {
			th.log.Warnf("Failed to close SFTP server listener: %v", err)
		}
	}

	// Stop the TFTP server.
	if th.tftpServerConn != nil {
		if err := th.tftpServerConn.Close(); err != nil {
			th.log.Warnf("Failed to close TFTP server connection: %v", err)
		}
	}

	// Stop the image server (HTTP and HTTPS) and remove its cache directory.
	if th.imgServerListener != nil {
		if err := th.imgServerListener.Close(); err != nil {
			th.log.Warnf("Failed to close image server listener: %v", err)
		}
	}
	if th.imgServerTLSListener != nil {
		if err := th.imgServerTLSListener.Close(); err != nil {
			th.log.Warnf("Failed to close image server HTTPS listener: %v", err)
		}
	}
	if th.imgServerDir != "" {
		if err := os.RemoveAll(th.imgServerDir); err != nil {
			th.log.Warnf("Failed to remove image cache dir %s: %v", th.imgServerDir, err)
		}
	}

	// Stop the Adam controller.
	// Not really necessary, Adam would die together with the evetest container.
	err = th.adamClient.Stop()
	if err != nil {
		th.log.Warnf("Failed to stop Adam controller: %v", err)
	}

	if th.test.executedTestSuite {
		// After running test-suite with the QEMU provider, remove the shared QEMU
		// artifacts directory. Artifacts from sub-tests have already been copied into
		// their test-specific artifact subdirectories during Close().
		if err := os.RemoveAll(th.qemuArtifactsDir()); err != nil {
			th.log.Warnf("Failed to remove the QEMU artifact directory: %v", err)
		}
	}

	_globalTH = nil
	if panicErr != nil {
		panic(panicErr)
	}
}

// Logger returns the logrus logger associated with the current test harness.
//
// Tests should use this logger for all test-related logging so that output
// is consistently formatted and integrated with the harness lifecycle
// (artifacts, verbosity settings, etc.)
func Logger() *logrus.Logger {
	th := getTestHarness()
	return th.userLog
}

// Setup evaluates and enforces the provided test requirements and prepares
// the test environment accordingly.
//
// The function first validates all supplied requirements. Next, it prepares
// (or generates) a network model, provisions and configures the required EVE device(s),
// and ensures that the SDN and broker infrastructure are running and reachable.
//
// Depending on the test context, Setup will start or reuse existing EVE and
// SDN virtual machines, establish connectivity to the SDN gRPC service using
// a broker-proxied IP-over-TCP tunnel, and apply the requested network model.
//
// requireCapabilities skips the current test if the active device provider
// (as advertised by the broker at connect time) does not support all of the
// given capabilities. Duplicate and unspecified entries are ignored.
func (th *TestHarness) requireCapabilities(required []api.Capability) {
	for _, cap := range required {
		if cap == api.Capability_CAPABILITY_UNSPECIFIED {
			continue
		}
		if !generics.ContainsItem(th.brokerCapabilities, cap) {
			th.t.Skipf("the active device provider does not support required "+
				"capability %s", cap)
		}
	}
}

// Setup processes the given requirements. When it returns successfully, all
// requirements are satisfied and the EVE device(s) is/are powered on and
// onboarded into the controller. Any failure during setup results in the
// test being failed or skipped.
func Setup(requirements ...Requirement) {
	th := getTestHarness()
	defer th.log.Infof("Setup complete")

	// Collect test requirements.
	edgeDevReqs := make(map[string]RequireEdgeDevice) // key: device name
	var netModel *api.NetworkModel
	var internetReq *RequireInternetConnectivity
	var requiredCaps []api.Capability
	th.ipv6OnlyRegistryMirrors = false
	th.skipRegistryMirrors = false
	th.setupFailure = nil

	for _, requirement := range requirements {
		switch req := requirement.(type) {
		case RequireEdgeDevice:
			if _, duplicate := edgeDevReqs[req.Name]; duplicate {
				th.t.Fatalf("Duplicate edge device name: %s", req.Name)
			}
			edgeDevReqs[req.Name] = req
			// A device that requires a TPM needs a provider able to attach one.
			if req.WithTPM {
				requiredCaps = append(requiredCaps, api.Capability_CAPABILITY_TPM)
			}
			if len(req.WithTPMPCRBanks) != 0 {
				if !req.WithTPM {
					th.t.Fatalf("TPM PCR banks require WithTPM for device %q", req.Name)
				}
				requiredCaps = append(requiredCaps, api.Capability_CAPABILITY_TPM_PCR_BANKS)
			}
		case RequireNetworkModel:
			netModel = proto.CloneOf(req.NetworkModel)
			// An SR-IOV capable port needs a provider able to emulate such a NIC.
			for _, port := range netModel.GetPorts() {
				if port.GetEveSriov() != nil {
					requiredCaps = append(requiredCaps, api.Capability_CAPABILITY_SRIOV_NIC)
				}
			}
		case RequireInternetConnectivity:
			internetReq = &req
		case RequireCapabilities:
			requiredCaps = append(requiredCaps, req.Capabilities...)
		case RequireDirectRegistryPulls:
			th.skipRegistryMirrors = true
		case RequireIPv6OnlyRegistryMirrors:
			th.ipv6OnlyRegistryMirrors = true
		default:
			th.t.Fatalf("Unsupported requirement: %T", req)
		}
	}

	// Skip the test if the active provider does not advertise a required capability.
	th.requireCapabilities(requiredCaps)

	// Validate edge device requirement.
	if len(edgeDevReqs) == 0 {
		th.t.Fatalf("Missing edge device requirement")
	}
	for _, devReq := range edgeDevReqs {
		if devReq.Name == "" {
			th.t.Fatalf("Missing edge device name")
		}
	}

	// Prepare network model.
	if netModel == nil {
		var devNames []string
		for devName := range edgeDevReqs {
			devNames = append(devNames, devName)
		}
		netModel = th.genDefaultNetworkModel(devNames)
	} else {
		// Make sure that device names and MAC addresses are defined.
		hasSRIOVPort := make(map[string]bool) // key: device name
		for _, port := range netModel.Ports {
			if port.GetEveDeviceName() == "" {
				if len(edgeDevReqs) > 1 {
					th.t.Fatalf(
						"Network model port is missing EveDeviceName; " +
							"with multiple onboarded EVE devices the target device " +
							"must be specified explicitly",
					)
				}
				// len(edgeDevReqs) == 1
				for name := range edgeDevReqs {
					port.EveDeviceName = name
				}
			}
			if _, requested := edgeDevReqs[port.GetEveDeviceName()]; !requested {
				th.t.Fatalf(
					"Network model port %q references device %q, which was not "+
						"requested for this test; the network model must match "+
						"the requested devices exactly",
					port.LogicalLabel, port.GetEveDeviceName())
			}
			if port.GetSdnMacAddress() == "" {
				mac := utils.GenerateMAC(constants.SDNDeviceName, port.LogicalLabel)
				port.SdnMacAddress = mac.String()
			}
			if port.GetEveMacAddress() == "" {
				mac := utils.GenerateMAC(port.EveDeviceName, port.LogicalLabel)
				port.EveMacAddress = mac.String()
			}
			// EVE names its SR-IOV capable NICs after all the others (see
			// Port.eve_sriov), whatever the order of ports.
			if port.GetEveSriov() != nil {
				hasSRIOVPort[port.EveDeviceName] = true
			} else if hasSRIOVPort[port.EveDeviceName] {
				th.t.Fatalf(
					"Network model port %q follows an SR-IOV capable port of "+
						"device %q; list the SR-IOV capable ports of a device last",
					port.LogicalLabel, port.EveDeviceName)
			}
		}
	}

	// Add controller configuration into the network model.
	netModel.ControllerConfig = &api.ControllerConfig{
		ControllerIps: []string{
			GetControllerIPv4().String(),
			GetControllerIPv6().String(),
		},
		ControllerPort: uint32(GetControllerPort()),
	}

	// Reuse devices if the requirements match the previous test
	// and the reuse policy for this test allows it.
	if th.maybeReuseDevices(edgeDevReqs, netModel) {
		th.log.Infof("Reusing devices from the previous test")
		// No need to set up devices; they are reused from the previous test.
		// Just check Internet connectivity if required.
		if internetReq != nil {
			th.checkInternetConnectivity(*internetReq)
		}
		return
	} else if len(th.devices) > 0 {
		th.log.Infof("Tearing down devices from the previous test")
		th.teardownDevices()
		// When running with the QEMU provider, remove the shared QEMU artifacts
		// directory. Artifacts from previous tests have already been copied into
		// their test-specific artifact subdirectories during Close().
		if err := os.RemoveAll(th.qemuArtifactsDir()); err != nil {
			th.log.Warnf("Failed to remove the QEMU artifact directory: %v", err)
		}
	}

	// Setup EVE devices.
	th.netbootOnboardCert = nil
	th.netbootOnboardKey = nil
	var netbootRefDev *deviceState
	devices := make(map[string]*deviceState)
	for devName, devReq := range edgeDevReqs {
		devState := &deviceState{name: devName, requirement: devReq}
		devices[devName] = devState
		th.prepareEVEDeviceForOnboarding(devState)
		th.prepareImageForEVEDevice(devState)
		if devReq.DeviceReusePolicy == CreateFromScratchWithNetworkBoot {
			// All netboot devices share one artifact bundle (see
			// buildNetbootArtifacts' doc comment), so it only needs to be
			// built once, for a representative device; every other netboot
			// device must request the same EVE image/config.
			if netbootRefDev == nil {
				netbootRefDev = devState
				th.buildNetbootArtifacts(devState)
			} else {
				th.verifyNetbootDeviceMatches(netbootRefDev, devState)
			}
		}
	}
	sdnUplinkIPs := th.setupEVEDevices(devices, netModel)
	if th.setupFailure != nil {
		return
	}
	th.devicesM.Lock()
	th.devices = devices
	th.devicesM.Unlock()

	// Establish an IP tunnel to SDN used for EVE <-> controller/test connectivity.
	th.openTunnelToSDN()
	th.setupSDNTunnelRoutes(sdnUplinkIPs)

	// Connect to the SDN gRPC server.
	// This function sets th.sdnConn and th.sdnClient (or fails with Fatal)
	th.connectToSDN(sdnUplinkIPs)

	// Check Internet connectivity if required.
	if internetReq != nil {
		th.checkInternetConnectivity(*internetReq)
	}

	// Apply the network model.
	ctx, cancel := context.WithTimeout(th.ctx, sdnApplyNetModelTimeout)
	th.log.Debugf("Submitting request to apply network model: %s", netModel)
	_, err := th.sdnClient.SetNetworkModel(ctx, &api.SDNSetNetworkModelRequest{
		NetworkModel: netModel,
	})
	cancel()
	if err != nil {
		th.t.Fatal(err)
	}
	th.netModelM.Lock()
	th.netModel = netModel
	th.netModelM.Unlock()
	th.log.Info("Successfully applied the network model")

	// Onboard EVE devices.
	th.onboardEVEDevices()
	if th.setupFailure != nil {
		return
	}

	// Configure K3s registry mirror on kubevirt devices if a mirror is specified.
	th.applyK3sRegistryMirrorIfConfigured()
}

// SetupExpectingFailure is Setup for a test whose device provisioning must
// fail, such as an installer the firmware refuses to boot. It returns the
// broker's SetupDevices or PowerOnDevice error, and fails the test if
// provisioning succeeds. No devices are available to the test afterwards.
func SetupExpectingFailure(requirements ...Requirement) error {
	th := getTestHarness()
	th.expectSetupFailure = true
	th.setupFailure = nil
	defer func() { th.expectSetupFailure = false }()
	Setup(requirements...)
	if th.setupFailure == nil {
		th.t.Fatalf("Device setup succeeded, but the test expects it to fail")
	}
	return th.setupFailure
}

// RunParallel runs workerFunc concurrently in numOfWorkers goroutines.
// workerFunc is invoked once per worker and is passed a zero-based
// workerIdx in the range [0, numOfWorkers).
// The function blocks until either:
//   - all workers complete successfully, or
//   - the test is marked as failed, in which case it returns immediately without
//     waiting for the remaining workers.
//
// This enables fail-fast behavior for parallel test execution.
func RunParallel(numOfWorkers int, workerFunc func(workerIdx int)) {
	th := getTestHarness()
	doneCh := make(chan struct{}, numOfWorkers)

	for i := 0; i < numOfWorkers; i++ {
		go func() {
			workerFunc(i)
			doneCh <- struct{}{}
		}()
	}

	th.testM.Lock()
	failedCh := th.test.failedCh
	th.testM.Unlock()

	waitCount := numOfWorkers
	for {
		select {
		case <-doneCh:
			waitCount--
			if waitCount == 0 {
				return
			}
		case <-failedCh:
			// A worker triggered T.Fatal;
			// fail fast and do not wait for the remaining workers.
			th.t.FailNow()
		}
	}
}

// Checkpoint marks a significant execution point in a test.
//
// Each checkpoint is identified by a name. If the environment variable
// EVETEST_PAUSE_ON_CHECKPOINT is set to the same name, test execution will pause
// when this checkpoint is reached.
//
// The test can be resumed via the CLI command:
//
//	evetest continue [--until <next-checkpoint>]
//
// This mechanism is primarily intended for interactive debugging and
// step-by-step inspection of long-running or complex tests.
func Checkpoint(name string) {
	th := getTestHarness()
	if name == "" {
		th.t.Fatalf("missing checkpoint name")
	}
	// Log the reached checkpoint on behalf of the test using the test logger.
	Logger().Infof("Reached checkpoint %q", name)
	th.checkpointM.Lock()
	shouldPause := th.pauseAtCheckpoint == name
	if shouldPause {
		th.pausedAtCheckpoint = name
	}
	// Captured under lock: Continue swaps th.resume on release.
	resumeCh := th.resume
	th.checkpointM.Unlock()

	if shouldPause {
		th.log.Infof("Paused at checkpoint %q", name)
		limitCh, stopLimit := th.pauseLimitTimer()
		defer stopLimit()
		select {
		case <-resumeCh:
			th.log.Infof("Resumed after checkpoint %q", name)
		case <-limitCh:
			th.log.Warnf("Pause limit of %v reached at checkpoint %q, resuming", th.pauseLimit, name)
			th.releasePause(resumeCh)
		case sig := <-th.sigCh:
			th.t.Fatalf("Received signal %v while paused at checkpoint %q", sig, name)
		case <-th.exitCh:
			th.log.Info("Exit requested while paused at checkpoint")
			th.t.SkipNow()
		}
	}
}

// UpdateNetworkModel updates the current network model,
// enforcing that device network ports cannot change at runtime.
func UpdateNetworkModel(netModel *api.NetworkModel) {
	th := getTestHarness()
	// Fail after releasing netModelM: with pause-on-failure, Fatal blocks
	// until resumed, and holding the lock would hang SSH-based CLI commands.
	if err := th.updateNetworkModel(netModel); err != nil {
		th.t.Fatal(err)
	}
}

func (th *TestHarness) updateNetworkModel(netModel *api.NetworkModel) error {
	th.netModelM.Lock()
	defer th.netModelM.Unlock()

	// Fill in fields that were assigned during Setup.
	// The caller may pass a model cloned from a static template that lacks these.
	for _, newPort := range netModel.GetPorts() {
		for _, curPort := range th.netModel.GetPorts() {
			if newPort.GetLogicalLabel() != curPort.GetLogicalLabel() {
				continue
			}
			if newPort.GetEveDeviceName() == "" {
				newPort.EveDeviceName = curPort.GetEveDeviceName()
			}
			if newPort.GetEveMacAddress() == "" {
				newPort.EveMacAddress = curPort.GetEveMacAddress()
			}
			if newPort.GetSdnMacAddress() == "" {
				newPort.SdnMacAddress = curPort.GetSdnMacAddress()
			}
			break
		}
	}
	if netModel.GetControllerConfig() == nil {
		netModel.ControllerConfig = th.netModel.GetControllerConfig()
	}

	// Only the set of ports (by logical label and device assignment) and the
	// kind of NIC behind each of them must stay the same -- properties like
	// AdminUp or TrafficControl may change.
	samePortSet := generics.EqualSetsFn(th.netModel.GetPorts(), netModel.GetPorts(),
		func(a, b *api.Port) bool {
			return a.GetLogicalLabel() == b.GetLogicalLabel() &&
				a.GetEveDeviceName() == b.GetEveDeviceName() &&
				a.GetEveMacAddress() == b.GetEveMacAddress() &&
				a.GetSdnMacAddress() == b.GetSdnMacAddress() &&
				proto.Equal(a.GetEveSriov(), b.GetEveSriov())
		})
	if !samePortSet {
		return errors.New(
			"it is not allowed to change the set of device network ports in runtime")
	}

	// Apply the new network model.
	ctx, cancel := context.WithTimeout(th.ctx, sdnApplyNetModelTimeout)
	th.log.Debugf("Submitting request to apply network model: %s", netModel)
	_, err := th.sdnClient.SetNetworkModel(ctx, &api.SDNSetNetworkModelRequest{
		NetworkModel: netModel,
	})
	cancel()
	if err != nil {
		return err
	}

	th.netModel = netModel
	th.log.Info("Successfully applied the new network model")
	return nil
}

// RotateControllerSigningCert rotates the certificate and private key with which
// the controller signs the AuthContainer that wraps every API response.
//
// Nothing has to be re-encrypted and no configuration has to be pushed: evetest
// always derives cipher contexts from the controller's ECDH certificate, never
// from the signing certificate (see encryptCipherData), so object-level
// encryption is untouched. Use RotateControllerEncryptCert for that.
//
// Unlike RotateControllerEncryptCert this does not wait for the device to pick
// the new certificate up; the caller decides what to wait for.
//
// Adam is deliberately not restarted: it re-reads the signing certificate and key
// from disk on every request, whereas a restart would regenerate all keypairs and
// undo the rotation.
func RotateControllerSigningCert() {
	th := getTestHarness()
	newPair, oldPair, err := th.adamClient.RotateSigningKeyPair()
	if err != nil {
		th.t.Fatalf("Failed to rotate the controller signing certificate: %v", err)
	}
	th.log.Infof("Rotated the controller signing certificate (serial %s -> %s)",
		oldPair.Cert.SerialNumber, newPair.Cert.SerialNumber)
}

// RotateControllerEncryptCert rotates the controller's ECDH certificate and
// private key -- the material every evetest cipher context is derived from --
// and migrates the deployed configuration onto it: for every onboarded device it
// registers a cipher context derived from the new certificate, re-encrypts every
// cipher block from the retired context to the new one, and re-applies the
// configuration.
//
// Pass the EdgeDeviceConfig builders the test still holds, and pass the ones it
// has been applying: configurations are pushed as they are, and EVE config is
// declarative, so a builder that is a subset of what the device has deployed
// silently un-deploys the difference. A builder left out keeps blocks encrypted
// against the retired certificate; a device with no builder given has its
// harness-held configuration migrated instead, and only if it holds cipher blocks.
//
// Ordering is load-bearing: install the certificates, wait for the device to
// publish the new one, only then push. Reversed, the device parses a cipher
// context for a certificate it does not have yet and takes a failed decrypt plus
// domainmgr's 30s retry. The wait is on EVE's ControllerCert publication because
// the /certs refetch is only triggered asynchronously, by
// controllercert_confighash (Adam >= 0.0.81), and a fetch that fails is not
// re-triggered. The push is required even though nothing else changed: zedagent
// skips re-parsing cipher contexts while the hash over the set is unchanged.
//
// Not safe to call while devices are still being set up: it mutates the
// harness-held configuration, which ApplyConfig also reads outside devicesM.
func RotateControllerEncryptCert(deviceConfigs ...*EdgeDeviceConfig) {
	th := getTestHarness()

	configByDevice := make(map[string]*EdgeDeviceConfig, len(deviceConfigs))
	for _, config := range deviceConfigs {
		if config == nil {
			continue
		}
		configByDevice[config.GetDeviceName()] = config
	}
	th.devicesM.Lock()
	for devName := range configByDevice {
		if _, found := th.devices[devName]; !found {
			th.devicesM.Unlock()
			th.t.Fatalf("RotateControllerEncryptCert was given a configuration "+
				"for unknown device %q", devName)
		}
	}
	th.devicesM.Unlock()

	// Snapshot the devices to migrate; crypto and HTTP below must not run with
	// devicesM held. A device the caller did not pass a builder for is only
	// migrated if its harness-held config actually contains cipher blocks:
	// otherwise it would get a cipher context it has no use for, and the resulting
	// config push would flip zedagent's cipher-context-set hash and force a
	// pointless re-parse of its app, network and datastore config. Devices whose
	// builder was passed explicitly are always processed, so a caller can force a
	// push. Sorted by name to keep the order of pushes deterministic.
	type rotationTarget struct {
		devName     string
		devECDHCert *x509.Certificate
		config      *EdgeDeviceConfig
	}
	var targets []rotationTarget
	var onboarded []string
	th.devicesM.Lock()
	for devName, devState := range th.devices {
		if devState.ID == NilUUID {
			continue
		}
		onboarded = append(onboarded, devName)
		if devState.ecdhCert == nil {
			continue
		}
		config, explicit := configByDevice[devName]
		if !explicit {
			config = devState.config
			if config == nil || !hasCipherBlocks(config.EdgeDevConfig) {
				continue
			}
		}
		targets = append(targets, rotationTarget{
			devName:     devName,
			devECDHCert: devState.ecdhCert,
			config:      config,
		})
	}
	th.devicesM.Unlock()
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].devName < targets[j].devName
	})
	sort.Strings(onboarded)

	newPair, oldPair, err := th.adamClient.RotateECDHKeyPair()
	if err != nil {
		th.t.Fatalf("Failed to rotate the controller ECDH certificate: %v", err)
	}
	th.log.Infof("Rotated the controller ECDH certificate (serial %s -> %s)",
		oldPair.Cert.SerialNumber, newPair.Cert.SerialNumber)

	// Every onboarded device is waited for, not just the ones being migrated: a
	// device skipped for having nothing encrypted still holds only the retired
	// certificate when this returns, so a later ApplyConfig that does introduce a
	// cipher block would reference a certificate the device does not have yet.
	for _, devName := range onboarded {
		GetEdgeDevice(devName).WaitUntilHasControllerCert(
			evecerts.ZCertType_CERT_TYPE_CONTROLLER_ECDH_EXCHANGE,
			utils.CertToPEM(newPair.Cert), deviceCertRefetchTimeout)
	}

	for _, target := range targets {
		oldCryptoCfg, err := utils.NewCryptoConfig(
			target.devECDHCert, oldPair.Cert, oldPair.Key)
		if err != nil {
			th.t.Fatalf("Failed to create crypto config for the retired "+
				"controller ECDH certificate (device %q): %v", target.devName, err)
		}
		newCryptoCfg, err := utils.NewCryptoConfig(
			target.devECDHCert, newPair.Cert, newPair.Key)
		if err != nil {
			th.t.Fatalf("Failed to create crypto config for the new "+
				"controller ECDH certificate (device %q): %v", target.devName, err)
		}
		cipherCtx, err := utils.CreateCipherCtx(newCryptoCfg)
		if err != nil {
			th.t.Fatalf("Failed to create cipher context for device %q: %v",
				target.devName, err)
		}
		cipherCtx, err = th.addCipherCtxToDevice(target.devName, cipherCtx)
		if err != nil {
			th.t.Fatalf("Failed to add cipher context to device %q: %v",
				target.devName, err)
		}

		// Under devicesM: on the implicit path target.config *is* the harness-held
		// config, which readers holding the lock (GetEVEConfig, getConfig) must not
		// observe half-migrated. Only the re-encryption is covered -- it is
		// CPU-only, whereas the push below does I/O and waits on the device.
		th.devicesM.Lock()
		err = reEncryptCipherBlocks(
			target.config.EdgeDevConfig, oldCryptoCfg, newCryptoCfg, cipherCtx)
		th.devicesM.Unlock()
		if err != nil {
			th.t.Fatalf("Failed to re-encrypt configuration of device %q: %v",
				target.devName, err)
		}
		GetEdgeDevice(target.devName).ApplyConfig(target.config, true, true)
		th.log.Infof("Device %q configuration migrated to the new controller "+
			"ECDH certificate", target.devName)
	}
}

// GetControllerSigningCertPEM returns the PEM encoding of the certificate the
// controller currently uses to sign API responses (see
// RotateControllerSigningCert). The device receives the same certificate via
// /certs as CERT_TYPE_CONTROLLER_SIGNING.
func GetControllerSigningCertPEM() []byte {
	th := getTestHarness()
	cert, _ := th.adamClient.GetSigningCertAndKey()
	if cert == nil {
		th.t.Fatalf("The controller signing certificate is not available yet; " +
			"the controller has not been started")
	}
	return utils.CertToPEM(cert)
}

// GetControllerEncryptCertPEM returns the PEM encoding of the controller's
// current ECDH certificate (see RotateControllerEncryptCert). The device receives
// the same certificate via /certs as CERT_TYPE_CONTROLLER_ECDH_EXCHANGE.
func GetControllerEncryptCertPEM() []byte {
	th := getTestHarness()
	cert, _ := th.adamClient.GetECDHCertAndKey()
	if cert == nil {
		th.t.Fatalf("The controller ECDH certificate is not available yet; " +
			"the controller has not been started")
	}
	return utils.CertToPEM(cert)
}

// GetControllerHostname returns the controller hostname (stored inside /config/server)
func GetControllerHostname() string {
	return "adam.evetest"
}

// GetControllerPort returns the port number on which the controller listens.
func GetControllerPort() uint16 {
	return 443
}

// GetControllerIPv4 returns the controller (Adam) IPv4 address.
func GetControllerIPv4() net.IP {
	return controllerIPv4
}

// GetControllerIPv6 returns the controller (Adam) IPv6 address and subnet
// associated with the container's default IPv6 route, if present.
func GetControllerIPv6() net.IP {
	return controllerIPv6
}

// GetImageServerIPv4 returns the IPv4 address of the HTTP image server.
func GetImageServerIPv4() net.IP {
	return imgServerIPv4
}

// GetImageServerPort returns the port of the HTTP image server.
func GetImageServerPort() uint16 {
	return imgServerPort
}

// GetImageServerSFTPPort returns the port of the SFTP server that serves the
// same directory as the HTTP image server (see DefaultSFTPUsername/Password).
func GetImageServerSFTPPort() uint16 {
	return imgServerSFTPPort
}

// GetImageServerHTTPSPort returns the port of the HTTPS listener that serves
// the same directory as the HTTP image server (see GetCACertPEM for the CA
// certificate trusting it).
func GetImageServerHTTPSPort() uint16 {
	return imgServerHTTPSPort
}

// GetCACertPEM returns the PEM encoding of the harness's own CA certificate
// -- the one that signed the image server's HTTPS certificate (see
// GetImageServerHTTPSPort). Pass it via HTTPStorage.HTTPSTrustedCACertsPEM
// to trust downloads from the built-in image server over HTTPS.
func GetCACertPEM() []byte {
	th := getTestHarness()
	return utils.CertToPEM(th.caCert)
}

// GetSrcIPv4ForInternetAccess returns the first non-link-local IPv4 address
// of the interface connecting container with the docker network.
// This IP should be used as the source IP when tests
// need to access the Internet from the evetest container.
func GetSrcIPv4ForInternetAccess() net.IP {
	th := getTestHarness()
	ips, err := utils.GetInterfaceIPs(th.dockerIntf)
	if err != nil {
		th.t.Fatal(err)
	}
	for _, ip := range ips {
		if ip.To4() == nil || !ip.IsGlobalUnicast() {
			continue
		}
		return ip
	}
	th.t.Fatalf("No suitable global-unicast IPv4 address found on %s",
		th.dockerIntf)
	return nil
}

// GetSrcIPv6ForInternetAccess returns the first global unicast IPv6 address
// assigned to the interface connecting container with the docker network.
// This IP should be used as the source address when tests need IPv6 Internet
// access from the evetest container.
func GetSrcIPv6ForInternetAccess() net.IP {
	th := getTestHarness()
	ips, err := utils.GetInterfaceIPs(th.dockerIntf)
	if err != nil {
		th.t.Fatal(err)
	}
	for _, ip := range ips {
		if ip.To4() != nil || !ip.IsGlobalUnicast() {
			continue
		}
		return ip
	}

	th.t.Fatalf("No suitable global-unicast IPv6 address found on %s",
		th.dockerIntf)
	return nil
}

// GetSrcIPv4ForEVEAccess returns the IPv4 address used as the source IP
// when a test communicates with EVE management services or EVE applications.
// This is exposed to allow network-model firewall rules (when enabled)
// to permit traffic between the test environment and EVE/app endpoints.
func GetSrcIPv4ForEVEAccess() net.IP {
	return sdnTunContainerIPv4
}

// GetSrcIPv6ForEVEAccess returns the IPv6 address used as the source IP
// when a test communicates with EVE management services or EVE applications.
// This is exposed to allow network-model firewall rules (when enabled)
// to permit traffic between the test environment and EVE/app endpoints.
func GetSrcIPv6ForEVEAccess() net.IP {
	return sdnTunContainerIPv6
}

func (th *TestHarness) qemuArtifactsDir() string {
	return filepath.Join(th.artifactDir, constants.QemuArtifactsDirname)
}

func (th *TestHarness) monitorAdam(adamLog *logrus.Entry) {
	defer th.wg.Done()
	for {
		select {
		case <-th.ctx.Done():
			adamLog.Info("Test harness context canceled, stopping Adam monitoring")
			return
		case status := <-th.adamStatusCh:
			if status.Type == controller.AdamStateCrashed {
				// TODO: Calling th.t.Fatalf here will not stop the main test,
				// because it is running in a different goroutine than the one executing the test.
				// Consider signaling the main test goroutine to fail instead.
				th.t.Fatalf("Adam crashed: %v", status.Err)
			}
		}
	}
}

func (th *TestHarness) runBrokerKeepAlive() {
	defer th.wg.Done()

	stream, err := th.brokerClient.KeepAlive(th.ctx)
	if err != nil {
		th.log.Errorf("KeepAlive failed: %v", err)
		return
	}

	// Send initial ping with client ID
	err = stream.Send(th.brokerKeepAlivePing())
	if err != nil {
		th.log.Errorf("Failed to send initial keepalive ping: %v", err)
		return
	}

	ticker := time.NewTicker(brokerKeepAlivePingInterval)
	defer ticker.Stop()

	// Loop to send periodic pings and receive pongs
	for {
		select {
		case <-th.ctx.Done():
			th.log.Info("Test harness context canceled, stopping keep-alive stream")
			return
		case <-ticker.C:
			// Send ping
			err = stream.Send(th.brokerKeepAlivePing())
			if err != nil {
				th.log.Errorf("Failed to send keepalive ping: %v", err)
				return
			}
			// Receive pong
			_, err = stream.Recv()
			if err != nil {
				th.log.Errorf("Failed to receive keepalive pong: %v", err)
				return
			}
			th.log.Tracef("Received keepalive pong")
		}
	}
}

// brokerKeepAlivePing also tells the broker which test runs, for
// "evetest broker status".
func (th *TestHarness) brokerKeepAlivePing() *api.KeepAlivePing {
	th.testM.Lock()
	currentTest := th.test.name
	if th.suite != nil && th.test.name != th.suite.name {
		currentTest = th.suite.name + "/" + th.test.name
	}
	th.testM.Unlock()
	return &api.KeepAlivePing{ClientId: th.brokerClientID, CurrentTest: currentTest}
}

func (th *TestHarness) runBrokerLogStream() {
	defer th.wg.Done()

	req := &api.LogsRequest{ClientId: th.brokerClientID}
	stream, err := th.brokerClient.StreamLogs(th.ctx, req)
	if err != nil {
		th.log.Errorf("StreamLogs failed: %v", err)
		return
	}

	for {
		m, err := stream.Recv()
		if err == io.EOF {
			return
		}
		if err != nil {
			if th.ctx.Err() != nil {
				th.log.Info(
					"Test harness context canceled, stopping broker log stream")
				return
			}
			th.log.Errorf("Broker log stream error: %v", err)
			return
		}
		level := logger.APILogSeverityToLogrusLevel(m.Severity)
		th.brokerLog.WithTime(m.Timestamp.AsTime()).Log(level, m.Message)
	}
}
