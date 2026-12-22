// Copyright (c) 2017-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Manage guest domains based on the subscribed collection of DomainConfig
// and publish the result in a collection of DomainStatus structs.
// We run a separate go routine for each domU to be able to boot and halt
// them concurrently and also pick up their state periodically.

package domainmgr

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-cmp/cmp"
	envp "github.com/hashicorp/go-envparse"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/activeapp"
	"github.com/lf-edge/eve/pkg/pillar/agentbase"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/canbus"
	"github.com/lf-edge/eve/pkg/pillar/cas"
	"github.com/lf-edge/eve/pkg/pillar/cipher"
	"github.com/lf-edge/eve/pkg/pillar/containerd"
	"github.com/lf-edge/eve/pkg/pillar/cpuallocator"
	"github.com/lf-edge/eve/pkg/pillar/cputopology"
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/kernelcmdline"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/qemudump"
	"github.com/lf-edge/eve/pkg/pillar/sema"
	"github.com/lf-edge/eve/pkg/pillar/sriov"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/cgroup"
	"github.com/lf-edge/eve/pkg/pillar/utils/cloudconfig"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/eve/pkg/pillar/utils/wait"
	zfsutil "github.com/lf-edge/eve/pkg/pillar/utils/zfs"
	"github.com/lf-edge/eve/pkg/pillar/worker"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"github.com/zededa/ghw"
	"gopkg.in/yaml.v2"
)

// waitForPCINetworkInterface polls sysfs for a network interface to appear
// on the given PCI device after releasing it from vfio-pci.  The kernel
// driver needs a moment to rebind and register the netdev.  Returns the
// actual kernel interface name, which may differ from the boot-time name
// stored in IoBundle.Ifname (the kernel's ethN counter only goes up, so
// after unbind+rebind the interface often gets a new sequential name).
func waitForPCINetworkInterface(pciAddr string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if found, ifname := types.PciLongToIfname(log, pciAddr); found {
			log.Noticef("waitForPCINetworkInterface: PCI %s appeared as %s", pciAddr, ifname)
			return ifname, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return "", fmt.Errorf("no network interface appeared for PCI %s within %v", pciAddr, timeout)
}

const (
	agentName  = "domainmgr"
	runDirname = "/run/" + agentName
	ciDirname  = runDirname + "/cloudinit" // For cloud-init images

	// Time limits for event loop handlers
	errorTime           = 3 * time.Minute
	warningTime         = 40 * time.Second
	casClientType       = "containerd"
	unknownStateRetries = 10
)

// Really a constant
var nilUUID = uuid.UUID{}

// domDirname holds the hypervisor-specific domain config files. A variable, so
// a test can activate a domain without /run.
var domDirname = runDirname + "/domains"

// Information related to VGA access
var vgaSwitch = false
var currentTTY = 0

func isPort(ctx *domainContext, ifname string) bool {
	ctx.dnsLock.Lock()
	defer ctx.dnsLock.Unlock()
	return types.IsPort(ctx.deviceNetworkStatus, ifname, "")
}

// Information for handleCreate/Modify/Delete
type domainContext struct {
	agentbase.AgentBase
	ps *pubsub.PubSub
	// The isPort function is called by different goroutines
	// hence we serialize the calls on a mutex.
	decryptCipherContext   cipher.DecryptCipherContext
	deviceNetworkStatus    types.DeviceNetworkStatus
	dnsLock                sync.Mutex
	assignableAdapters     *types.AssignableAdapters
	DNSinitialized         bool // Received DeviceNetworkStatus
	subDeviceNetworkStatus pubsub.Subscription
	subPhysicalIOAdapter   pubsub.Subscription
	subDomainConfig        pubsub.Subscription
	pubDomainStatus        pubsub.Publication
	subGlobalConfig        pubsub.Subscription
	subZFSPoolStatus       pubsub.Subscription
	pubAssignableAdapters  pubsub.Publication
	pubDomainMetric        pubsub.Publication
	pubHostMemory          pubsub.Publication
	pubProcessMetric       pubsub.Publication
	pubCipherBlockStatus   pubsub.Publication
	pubCapabilities        pubsub.Publication
	subNodeAgentStatus     pubsub.Subscription
	cipherMetrics          *cipher.AgentMetrics
	createSema             *sema.Semaphore
	GCComplete             bool

	usbAccess               bool
	setInitialUsbAccess     bool
	vgaAccess               bool
	setInitialVgaAccess     bool
	consoleAccess           bool
	setInitialConsoleAccess bool

	// hostMoves moves host sharable devices (GPUs) between their host
	// driver and vfio-pci; hostMoveFailed holds, per group, the direction
	// of a move that failed, so it is not retried until the usage changes.
	hostMoves      worker.Worker
	hostMoveFailed map[string]hostMoveFailure

	GCInitialized       bool
	domainBootRetryTime uint32 // In seconds
	metricInterval      uint32 // In seconds
	pids                map[uint32]bool
	// Common CAS client which can be used by multiple routines.
	// There is no shared data so its safe to be used by multiple goroutines
	casClient cas.CAS

	// From global config setting
	processCloudInitMultiPart bool
	publishTicker             flextimer.FlexTickerHandle
	// cli options
	hypervisorPtr *string
	// CPUs management
	cpuPlacement        *cpuPlacement
	cpuPinningSupported bool
	// subCPUDemandSet is zedmanager's set of apps intended to run, with their
	// CPU intent. Placement is planned over it rather than over the
	// DomainConfigs received so far, which cover only the apps whose volumes
	// already resolved.
	subCPUDemandSet pubsub.Subscription
	// pubCPUPoolStatus carries the node CPU pool report to zedagent, which
	// projects it onto ZInfoDevice.cpu_pools. domainmgr owns the allocator, so
	// it is the only agent that can compute it.
	pubCPUPoolStatus pubsub.Publication
	// hostCpuset keeps the host processes on the housekeeping CPUs; nil where
	// EVE does not pin workloads (see hostcpuset.go).
	hostCpuset *hostCpuset
	// cpuTopologyPinningSupported is Capabilities.CPUTopologyPinning: whether
	// this node can apply a whole-core placement (per-vCPU pinning and a guest
	// SMT topology).
	cpuTopologyPinningSupported bool
	// Is it EVE 'k'
	hvTypeKube bool
	nodeName   string

	// Crash-dump handling. dumpMgr owns the
	// vault dump storage (compression/quota/rotation); nil if unavailable.
	// The three flags mirror the debug.qemu.* global settings.
	dumpMgr          *qemudump.Manager
	qemuProcessCore  bool
	qemuGuestCore    bool
	qemuPauseOnCrash bool
	qemuGdb          bool
}

// AddAgentSpecificCLIFlags adds CLI options
func (ctx *domainContext) AddAgentSpecificCLIFlags(flagSet *flag.FlagSet) {
	allHypervisors, enabledHypervisors := hypervisor.GetAvailableHypervisors()
	ctx.hypervisorPtr = flagSet.String("h", enabledHypervisors[0], fmt.Sprintf("Current hypervisor %+q", allHypervisors))
}

func (ctx *domainContext) publishAssignableAdapters() {
	log.Functionf("Publishing %v", *ctx.assignableAdapters)
	ctx.pubAssignableAdapters.Publish("global", *ctx.assignableAdapters)
}

var hyper hypervisor.Hypervisor // Current hypervisor
var logger *logrus.Logger
var log *base.LogObject

// Run - Main function
func Run(ps *pubsub.PubSub, loggerArg *logrus.Logger, logArg *base.LogObject, arguments []string, baseDir string) int { //nolint:gocyclo
	logger = loggerArg
	log = logArg

	// These settings can be overridden by GlobalConfig
	// Note that if this device has never connected to the controller
	// usbAccess is set to true. Once it connects it will get the default
	// from the controller which is likely to be false. That is persisted
	// hence will be overridden in handleGlobalConfig below.
	// This helps onboarding new hardware by making keyboard etc available,
	// unless /config/local_access_disabled rules it out (allowLocalAccess).
	domainCtx := domainContext{
		ps:                  ps,
		usbAccess:           allowLocalAccess(true),
		vgaAccess:           allowLocalAccess(true),
		domainBootRetryTime: 600,
		pids:                make(map[uint32]bool),
		cipherMetrics:       cipher.NewAgentMetrics(agentName),
		metricInterval:      10,
		hvTypeKube:          base.IsHVTypeKube(),
	}
	agentbase.Init(&domainCtx, logger, log, agentName,
		agentbase.WithBaseDir(baseDir),
		agentbase.WithPidFile(),
		agentbase.WithArguments(arguments))

	var err error
	handlersInit()

	hyper, err = hypervisor.GetHypervisor(*domainCtx.hypervisorPtr)
	if err != nil {
		log.Fatal(err)
	}

	log.Functionf("Starting %s with %s hypervisor backend", agentName, hyper.Name())

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(25 * time.Second)
	ps.StillRunning(agentName, warningTime, errorTime)

	if _, err := os.Stat(runDirname); err != nil {
		log.Tracef("Create %s", runDirname)
		if err := os.MkdirAll(runDirname, 0700); err != nil {
			log.Fatal(err)
		}
	}
	if err := os.RemoveAll(domDirname); err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stat(ciDirname); err == nil {
		if err := os.RemoveAll(ciDirname); err != nil {
			log.Fatal(err)
		}
	}
	if _, err := os.Stat(domDirname); err != nil {
		if err := os.MkdirAll(domDirname, 0700); err != nil {
			log.Fatal(err)
		}
	}
	if _, err := os.Stat(ciDirname); err != nil {
		if err := os.MkdirAll(ciDirname, 0700); err != nil {
			log.Fatal(err)
		}
	}

	// Publish metrics for zedagent every 10 seconds and
	// adjust publishTicker interval if global MetricInterval changed later
	interval := time.Duration(domainCtx.metricInterval) * time.Second
	maxInterval := float64(interval)
	minInterval := maxInterval * 0.3
	domainCtx.publishTicker = flextimer.NewRangeTicker(time.Duration(minInterval), time.Duration(maxInterval))

	aa := types.AssignableAdapters{}
	domainCtx.assignableAdapters = &aa
	domainCtx.hostMoves = newHostMoveWorker(&domainCtx)
	hostMoveTicker := time.NewTicker(hostMoveRetryInterval)

	// Allow only one concurrent domain create
	domainCtx.createSema = sema.New(log, 1)
	domainCtx.createSema.P(1)

	pubDomainStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.DomainStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubDomainStatus = pubDomainStatus
	pubDomainStatus.ClearRestarted()

	pubAssignableAdapters, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.AssignableAdapters{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubAssignableAdapters = pubAssignableAdapters

	pubDomainMetric, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.DomainMetric{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubDomainMetric = pubDomainMetric

	pubProcessMetric, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.ProcessMetric{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubProcessMetric = pubProcessMetric

	pubHostMemory, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.HostMemory{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubHostMemory = pubHostMemory
	pubHostMemory.ClearRestarted()

	pubCipherBlockStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.CipherBlockStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubCipherBlockStatus = pubCipherBlockStatus
	pubCipherBlockStatus.ClearRestarted()

	cipherMetricsPub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.CipherMetrics{},
	})
	if err != nil {
		log.Fatal(err)
	}

	capabilitiesInfoPub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.Capabilities{},
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubCapabilities = capabilitiesInfoPub

	cpuPoolStatusPub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.CPUPoolStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.pubCPUPoolStatus = cpuPoolStatusPub

	// Look for nodeagent status
	subNodeAgentStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "nodeagent",
		MyAgentName: agentName,
		TopicImpl:   types.NodeAgentStatus{},
		Activate:    false,
		Persistent:  false,
		Ctx:         &domainCtx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subNodeAgentStatus = subNodeAgentStatus
	subNodeAgentStatus.Activate()

	// Look for controller certs which will be used for decryption
	subControllerCert, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedagent",
		MyAgentName: agentName,
		TopicImpl:   types.ControllerCert{},
		Activate:    false,
		Ctx:         &domainCtx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
		Persistent:  false,
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.decryptCipherContext.Log = log
	domainCtx.decryptCipherContext.AgentName = agentName
	domainCtx.decryptCipherContext.AgentMetrics = domainCtx.cipherMetrics
	domainCtx.decryptCipherContext.PubSubControllerCert = subControllerCert
	subControllerCert.Activate()

	// Look for edge node certs which will be used for decryption
	subEdgeNodeCert, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "tpmmgr",
		MyAgentName: agentName,
		TopicImpl:   types.EdgeNodeCert{},
		Activate:    false,
		Persistent:  true,
		Ctx:         &domainCtx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.decryptCipherContext.PubSubEdgeNodeCert = subEdgeNodeCert
	subEdgeNodeCert.Activate()

	// Look for global config such as log levels
	subGlobalConfig, err := ps.NewSubscription(
		pubsub.SubscriptionOptions{
			AgentName:     "zedagent",
			MyAgentName:   agentName,
			TopicImpl:     types.ConfigItemValueMap{},
			Persistent:    false,
			Activate:      false,
			Ctx:           &domainCtx,
			CreateHandler: handleGlobalConfigCreate,
			ModifyHandler: handleGlobalConfigModify,
			DeleteHandler: handleGlobalConfigDelete,
			SyncHandler:   handleGlobalConfigSync,
			WarningTime:   warningTime,
			ErrorTime:     errorTime,
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subGlobalConfig = subGlobalConfig
	subGlobalConfig.Activate()

	// Watch DNS to learn which ports are used for management.
	subDeviceNetworkStatus, err := ps.NewSubscription(
		pubsub.SubscriptionOptions{
			AgentName:     "nim",
			MyAgentName:   agentName,
			TopicImpl:     types.DeviceNetworkStatus{},
			Activate:      false,
			Ctx:           &domainCtx,
			CreateHandler: handleDNSCreate,
			ModifyHandler: handleDNSModify,
			DeleteHandler: handleDNSDelete,
			WarningTime:   warningTime,
			ErrorTime:     errorTime,
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subDeviceNetworkStatus = subDeviceNetworkStatus
	subDeviceNetworkStatus.Activate()

	// Subscribe to PhysicalIOAdapterList from zedagent.
	// Do not activate until we have DNS.
	subPhysicalIOAdapter, err := ps.NewSubscription(
		pubsub.SubscriptionOptions{
			AgentName:     "zedagent",
			MyAgentName:   agentName,
			TopicImpl:     types.PhysicalIOAdapterList{},
			Activate:      false,
			Ctx:           &domainCtx,
			CreateHandler: handlePhysicalIOAdapterListCreate,
			ModifyHandler: handlePhysicalIOAdapterListModify,
			DeleteHandler: handlePhysicalIOAdapterListDelete,
			WarningTime:   warningTime,
			ErrorTime:     errorTime,
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subPhysicalIOAdapter = subPhysicalIOAdapter
	subZFSPoolStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zfsmanager",
		MyAgentName: agentName,
		TopicImpl:   types.ZFSPoolStatus{},
		Activate:    true,
		Ctx:         &domainCtx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subZFSPoolStatus = subZFSPoolStatus

	subCPUDemandSet, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedmanager",
		MyAgentName:   agentName,
		TopicImpl:     types.CPUDemandSet{},
		Activate:      true,
		Ctx:           &domainCtx,
		CreateHandler: handleCPUDemandSetCreate,
		ModifyHandler: handleCPUDemandSetModify,
		DeleteHandler: handleCPUDemandSetDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subCPUDemandSet = subCPUDemandSet

	// Subscribe to DomainConfig from zedmanager. Created here, with the demand
	// set, because CPU placement plans over both from the first demand set on;
	// activated once domainmgr is ready to run domains.
	subDomainConfig, err := ps.NewSubscription(
		pubsub.SubscriptionOptions{
			AgentName:      "zedmanager",
			MyAgentName:    agentName,
			TopicImpl:      types.DomainConfig{},
			Activate:       false,
			Ctx:            &domainCtx,
			CreateHandler:  handleDomainCreate,
			ModifyHandler:  handleDomainModify,
			DeleteHandler:  handleDomainDelete,
			RestartHandler: handleRestart,
			WarningTime:    warningTime,
			ErrorTime:      errorTime,
		})
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.subDomainConfig = subDomainConfig

	// Wait for ConfigItemValueMap
	for !domainCtx.GCComplete {
		log.Noticef("waiting for GCComplete")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case <-domainCtx.publishTicker.C:
			publishProcessesHandler(&domainCtx)

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Noticef("processed GCComplete")

	if !domainCtx.setInitialUsbAccess {
		log.Functionf("GCComplete but not setInitialUsbAccess => first boot")
		// Enable USB keyboard and storage
		domainCtx.usbAccess = allowLocalAccess(true)
		updateUsbAccess(&domainCtx)
		domainCtx.setInitialUsbAccess = true
	}

	if !domainCtx.setInitialVgaAccess {
		log.Functionf("GCComplete but not setInitialVgaAccess => first boot")
		// Enable VGA
		domainCtx.vgaAccess = allowLocalAccess(true)
		updateVgaAccess(&domainCtx)
		domainCtx.setInitialVgaAccess = true
	}

	if !domainCtx.setInitialConsoleAccess {
		log.Functionf("GCComplete but not setInitialConsoleAccess => first boot")
		// Auto-enable the console only while the device is not yet
		// onboarded to a controller.
		domainCtx.consoleAccess = allowLocalAccess(!isDeviceOnboarded(ps))
		updateConsoleAccess(&domainCtx)
		domainCtx.setInitialConsoleAccess = true
	}

	// The Kubernetes node name is derived from EdgeNodeInfo, which is static
	// for the lifetime of a boot; resolve it once up front. zedagent publishes
	// EdgeNodeInfo only once the device has config from a controller, so wait
	// only after the first-boot USB, VGA and console access above: a device
	// that is not onboarded yet needs its local keyboard and console.
	if domainCtx.hvTypeKube {
		domainCtx.nodeName, err = wait.WaitForNodeName(ps, log, agentName,
			warningTime, errorTime, 0)
		if err != nil {
			log.Fatal(err)
		}
		log.Noticef("Got nodeName %s", domainCtx.nodeName)
	}

	// Pick up debug aka log level before we start real work
	for !domainCtx.GCInitialized {
		log.Noticef("waiting for GCInitialized")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case <-domainCtx.publishTicker.C:
			publishProcessesHandler(&domainCtx)

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Noticef("processed GlobalConfig")

	// The CPU topology decides what the node can advertise, so it is read
	// before the capabilities are published.
	domainCtx.cpuPlacement = newCPUPlacement(newHostPlacer())
	// DomainStatus is in /run, so this matters only across a domainmgr restart:
	// the running workloads keep their CPUs, from before anything is planned or
	// reported.
	domainCtx.cpuPlacement.reseed(&domainCtx)

	capabilitiesSent := false
	capabilitiesTicker := time.NewTicker(5 * time.Second)
	if err := getAndPublishCapabilities(&domainCtx, hyper); err != nil {
		log.Warnf("getAndPublishCapabilities: %v", err)
	} else {
		capabilitiesSent = true
		capabilitiesTicker.Stop()
	}

	log.Functionf("Creating %s at %s", "metricsTimerTask", agentlog.GetMyStack())
	go metricsTimerTask(&domainCtx, hyper)

	// Before starting to process DomainConfig, domainmgr should (in this order):
	//   1. wait for NIM to publish DNS to learn which ports are used for management
	//   2. wait for PhysicalIOAdapters (from zedagent) to be processed
	//   3. wait for capabilities information from hypervisor
	// Note: 3 may come in any order
	for !domainCtx.assignableAdapters.Initialized ||
		len(domainCtx.deviceNetworkStatus.Ports) == 0 ||
		!capabilitiesSent {
		log.Noticef("Waiting for AssignableAdapters, DPC with management ports " +
			"and hypervisor capabilities")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case change := <-subDeviceNetworkStatus.MsgChan():
			wasDNSInitialized := domainCtx.DNSinitialized
			subDeviceNetworkStatus.ProcessChange(change)
			if domainCtx.DNSinitialized && !wasDNSInitialized {
				subPhysicalIOAdapter.Activate()
			}

		case change := <-subEdgeNodeCert.MsgChan():
			subEdgeNodeCert.ProcessChange(change)

		case change := <-subPhysicalIOAdapter.MsgChan():
			subPhysicalIOAdapter.ProcessChange(change)

		case res := <-domainCtx.hostMoves.MsgChan():
			res.Process(&domainCtx, false)

		case change := <-subZFSPoolStatus.MsgChan():
			subZFSPoolStatus.ProcessChange(change)

		case change := <-subCPUDemandSet.MsgChan():
			subCPUDemandSet.ProcessChange(change)

		case <-domainCtx.publishTicker.C:
			publishProcessesHandler(&domainCtx)

		case <-capabilitiesTicker.C:
			if err := getAndPublishCapabilities(&domainCtx, hyper); err != nil {
				log.Warnf("getAndPublishCapabilities: %v", err)
			} else {
				capabilitiesSent = true
				capabilitiesTicker.Stop()
			}

		// Run stillRunning since we waiting for zedagent to deliver
		// PhysicalIO which depends on controller connectivity
		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Noticef("Have %d assignable adapters", len(aa.IoBundleList))

	// at that stage we should have Capabilities published
	caps, err := lookupCapabilities(&domainCtx)
	if err != nil {
		log.Fatal(err)
	}
	domainCtx.cpuPinningSupported = caps.CPUPinning
	domainCtx.cpuTopologyPinningSupported = caps.CPUTopologyPinning

	// Need to wait for things to get started
	for i := 0; true; i++ {
		delay := 10
		_, err = hyper.GetHostCPUMem()
		if err == nil {
			break
		}
		if i == 10 {
			log.Fatalf("Failed %d times due to %s", i, err)
		}
		log.Warnf("Retrying in %d seconds due to %s", delay, err)
		time.Sleep(time.Duration(delay) * time.Second)
		ps.StillRunning(agentName, warningTime, errorTime)
	}

	// Keep the host processes off the CPUs workloads hold, where EVE pins
	// workloads; under EVE-k the kubelet owns the cgroups.
	if domainCtx.cpuTopologyPinningSupported {
		if h, err := newHostCpuset("/proc"); err == nil {
			domainCtx.hostCpuset = h
		} else {
			log.Warnf("host cpuset: %v; host processes may run on dedicated CPUs", err)
		}
	}
	// On a node with no pinned workload this is the only report of its CPUs,
	// and it is what first confines the host processes.
	domainCtx.cpuPlacement.publish(&domainCtx)

	// Wait until we have been onboarded aka know our own UUID however we do not use the UUID
	if _, err := wait.WaitForOnboarded(ps, log, agentName, warningTime, errorTime); err != nil {
		log.Fatal(err)
	}
	log.Noticef("device is onboarded")

	if err := wait.WaitForVault(ps, log, agentName, warningTime, errorTime); err != nil {
		log.Fatal(err)
	}

	log.Functionf("processed vault status")

	// The vault is unlocked now, so the encrypted dump directory is reachable.
	// Build the dump-storage manager and install the qemu core_pattern.
	domainCtx.dumpMgr = setupDumpManager()

	if err := containerd.StartUserContainerdInstance(); err != nil {
		log.Fatalf("StartUserContainerdInstance: failed %v", err)
	}

	if err := containerd.WaitForUserContainerd(ps, log, agentName, warningTime, errorTime); err != nil {
		log.Fatal(err)
	}
	log.Functionf("user containerd ready")

	// wait for kubernetes to be ready in EVE 'k' mode, if gets error, move on
	if domainCtx.hvTypeKube {
		log.Noticef("Domainmgr run: wait for kubernetes")

		// Resolve ClusterType from EdgeNodeClusterConfig before entering the
		// kubernetes readiness wait. By this point vault and containerd are
		// already up, so zedagent will have published EdgeNodeClusterConfig.
		var encc types.EdgeNodeClusterConfig
		subEncc, subEnccErr := ps.NewSubscription(pubsub.SubscriptionOptions{
			AgentName:   "zedagent",
			MyAgentName: agentName,
			TopicImpl:   types.EdgeNodeClusterConfig{},
			Activate:    false,
			Ctx:         &encc,
			CreateHandler: func(ctxArg interface{}, key string, configArg interface{}) {
				*ctxArg.(*types.EdgeNodeClusterConfig) = configArg.(types.EdgeNodeClusterConfig)
			},
			ModifyHandler: func(ctxArg interface{}, key string, configArg interface{}, _ interface{}) {
				*ctxArg.(*types.EdgeNodeClusterConfig) = configArg.(types.EdgeNodeClusterConfig)
			},
			WarningTime: warningTime,
			ErrorTime:   errorTime,
		})
		if subEnccErr != nil {
			log.Errorf("Domainmgr: subscribe EdgeNodeClusterConfig: %v", subEnccErr)
		} else {
			_ = subEncc.Activate()
			enccTimeout := time.NewTimer(60 * time.Second)
		enccWait:
			for {
				select {
				case change := <-subEncc.MsgChan():
					subEncc.ProcessChange(change)
					if encc.Initialized {
						break enccWait
					}
				case <-enccTimeout.C:
					log.Warnf("Domainmgr: timeout waiting for EdgeNodeClusterConfig")
					break enccWait
				case <-stillRunning.C:
					ps.StillRunning(agentName, warningTime, errorTime)
				}
			}
			enccTimeout.Stop()
			if err := subEncc.Close(); err != nil {
				log.Errorf("Domainmgr: close EdgeNodeClusterConfig sub: %v", err)
			}
		}

		// Assume single node: where kubevirt is running
		waitForKubevirtFlag := true

		if encc.Valid && encc.ClusterType != types.ClusterTypeReplicatedStorage {
			waitForKubevirtFlag = false
		}
		// KubeVirt is only installed on amd64, other arches run apps as pods
		if runtime.GOARCH != "amd64" {
			waitForKubevirtFlag = false
		}
		componentsGate, gateErr := kubeapi.NewKubeComponentsGate(ps, agentName)
		if gateErr != nil {
			log.Fatal(gateErr)
		}
		kubeOpts := kubeapi.WaitForKubernetesOptions{
			WaitForKubevirt: waitForKubevirtFlag,
			ComponentsGate:  componentsGate,
		}
		for {
			err = kubeapi.WaitForKubernetes(agentName, ps, stillRunning, domainCtx.nodeName, kubeOpts)
			if err == nil {
				break
			}
			if waitForKubevirtFlag {
				log.Warnf("Domainmgr: WaitForKubernetes not satisfied: %v, retrying", err)
				continue
			}
			log.Errorf("Domainmgr: WaitForKubernetes error %v", err)
			break
		}
		if err == nil {
			// If device rebooted abruptly, kubernetes did not get time to stop the VMs.
			// They will be in failed state, so clean them up if they exists.
			// We have to do this only on single node config. In the cluster setup the VMs
			// will be running on some other node after failover.
			// Even in single node one might wonder why we need to delete VMI when node is coming up
			// after reboot !! This is for very corner case, if the user deleted the app in the controller when
			// the device is powered off. Next config refresh will see app is gone and domainmgr will not do anything.
			// But kubernetes thinks app is still running and starts. So its safe to delete all replica sets at the start
			// on single node installs.
			if err := kubeapi.EnsureVMsDeschedulerAnnotated(log); err != nil {
				log.Errorf("domainmgr: EnsureVMsDeschedulerAnnotated: %v", err)
			}

			clusterMode := kubeapi.IsClusterMode(domainCtx.ps,
				log, agentName)

			if !clusterMode {
				count, err := kubeapi.CleanupStaleVMIRs()
				log.Noticef("domainmgr cleanup vmirs count %d, %v", count, err)
			}

		}
	}

	if domainCtx.casClient, err = cas.NewCAS(casClientType); err != nil {
		err = fmt.Errorf("Run: exception while initializing CAS client: %s", err.Error())
		log.Fatal(err)
	}

	//casClient which is commonly used across volumemgr will be closed when volumemgr exits.
	defer domainCtx.casClient.CloseClient()

	subDomainConfig.Activate()

	for {
		select {
		case change := <-subNodeAgentStatus.MsgChan():
			subNodeAgentStatus.ProcessChange(change)

		case change := <-subControllerCert.MsgChan():
			subControllerCert.ProcessChange(change)

		case change := <-subEdgeNodeCert.MsgChan():
			subEdgeNodeCert.ProcessChange(change)

		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case change := <-subDomainConfig.MsgChan():
			subDomainConfig.ProcessChange(change)

		case change := <-subCPUDemandSet.MsgChan():
			subCPUDemandSet.ProcessChange(change)

		case change := <-subDeviceNetworkStatus.MsgChan():
			subDeviceNetworkStatus.ProcessChange(change)

		case change := <-subZFSPoolStatus.MsgChan():
			subZFSPoolStatus.ProcessChange(change)

		case change := <-subPhysicalIOAdapter.MsgChan():
			subPhysicalIOAdapter.ProcessChange(change)

		case res := <-domainCtx.hostMoves.MsgChan():
			res.Process(&domainCtx, false)

		case <-hostMoveTicker.C:
			retryHostMoves(&domainCtx)

		case <-domainCtx.publishTicker.C:
			start := time.Now()
			err = domainCtx.cipherMetrics.Publish(log, cipherMetricsPub, "global")
			if err != nil {
				log.Errorln(err)
			}
			ps.CheckMaxTimeTopic(agentName, "publishTimer", start,
				warningTime, errorTime)
			publishProcessesHandler(&domainCtx)

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
}

// newHostPlacer builds the CPU placer over this node's topology, the CPUs
// reserved for EVE and the CPUs the kernel isolates.
func newHostPlacer() *cpuallocator.Placer {
	cpusReserved, err := getReservedCPUsNum()
	if err != nil {
		log.Warnf("Failed to get reserved CPU number, use 1 by default: %s", err)
	}
	// EVE's services are allowed the lowest eve_max_vcpus CPUs, which no
	// pinned workload is given.
	reserved := make([]cputopology.LCPU, cpusReserved)
	for i := range reserved {
		reserved[i] = cputopology.LCPU(i)
	}
	topo, err := cputopology.Discover()
	if err != nil {
		// The synthesized model cannot tell SMT siblings apart, so the placer
		// gives no workload CPUs of its own on it.
		log.Errorf("CPU topology discovery failed (%v); no workload is given "+
			"CPUs of its own on this node", err)
	}
	isolated, _, err := cputopology.KernelIsolation(ghw.ContextFromEnv())
	if err != nil {
		log.Errorf("CPU isolation: cannot read the CPUs the kernel isolates: %v", err)
	}
	placer, err := cpuallocator.NewPlacer(topo, reserved, isolated)
	if err != nil {
		log.Fatalf("Cannot allocate CPUs (check the eve_max_vcpus kernel argument): %s", err)
	}
	log.Noticef("CPU topology: %d physical cores", len(topo.Cores))
	if len(isolated) > 0 {
		log.Noticef("Kernel isolates CPUs %v; they go only to workloads that "+
			"ask for kernel isolation, and everything else is kept off them",
			isolated)
	}
	for _, issue := range placer.IsolationIssues() {
		log.Errorf("CPU isolation: %s", issue.Error)
	}
	return placer
}

func getReservedCPUsNum() (uint32, error) {
	cmdline, err := kernelcmdline.Current()
	if err != nil {
		return 1, err
	}
	value, ok := cmdline.Value("eve_max_vcpus")
	if !ok {
		return 1, errors.New("kernel arg 'eve_max_vcpus' not found")
	}
	cpusReserved, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 1, errors.New("value of kernel arg 'eve_max_vcpus' is malformed")
	}
	return uint32(cpusReserved), nil
}

func publishProcessesHandler(domainCtx *domainContext) {
	start := time.Now()
	metrics, pids := gatherProcessMetricList(domainCtx)
	for _, m := range metrics {
		publishProcessMetric(domainCtx, &m)
	}
	unpublishRemovedPids(domainCtx, domainCtx.pids, pids)
	domainCtx.pids = pids
	domainCtx.ps.CheckMaxTimeTopic(agentName, "publishProcesses", start,
		warningTime, errorTime)
}

func handleRestart(ctxArg interface{}, restartCounter int) {
	log.Functionf("handleRestart(%d)", restartCounter)
	ctx := ctxArg.(*domainContext)
	if restartCounter != 0 {
		log.Functionf("handleRestart: avoid cleanup")
		ctx.pubDomainStatus.SignalRestarted()
		return
	}
}

// The demand set is a placement input: a change re-plans and wakes every
// workload to bring itself in line.
func handleCPUDemandSetCreate(ctxArg interface{}, key string, _ interface{}) {
	handleCPUDemandSetImpl(ctxArg)
}

func handleCPUDemandSetModify(ctxArg interface{}, key string, _ interface{},
	_ interface{}) {
	handleCPUDemandSetImpl(ctxArg)
}

func handleCPUDemandSetDelete(ctxArg interface{}, key string, _ interface{}) {
	handleCPUDemandSetImpl(ctxArg)
}

func handleCPUDemandSetImpl(ctxArg interface{}) {
	ctx := ctxArg.(*domainContext)
	ctx.cpuPlacement.inputsChanged(ctx)
}

func publishDomainStatus(ctx *domainContext, status *types.DomainStatus) {

	key := status.Key()
	log.Tracef("publishDomainStatus(%s)", key)
	pub := ctx.pubDomainStatus
	pub.Publish(key, *status)
}

func unpublishDomainStatus(ctx *domainContext, status *types.DomainStatus) {

	key := status.Key()
	log.Tracef("unpublishDomainStatus(%s)", key)
	pub := ctx.pubDomainStatus
	st, _ := pub.Get(key)
	if st == nil {
		log.Errorf("unpublishDomainStatus(%s) not found", key)
		return
	}
	pub.Unpublish(key)
}

func publishCipherBlockStatus(ctx *domainContext,
	status types.CipherBlockStatus) {
	key := status.Key()
	if ctx == nil || len(status.Key()) == 0 {
		return
	}
	log.Tracef("publishCipherBlockStatus(%s)", key)
	pub := ctx.pubCipherBlockStatus
	pub.Publish(key, status)
}

func unpublishCipherBlockStatus(ctx *domainContext, key string) {
	if ctx == nil || len(key) == 0 {
		return
	}
	log.Tracef("unpublishCipherBlockStatus(%s)", key)
	pub := ctx.pubCipherBlockStatus
	st, _ := pub.Get(key)
	if st == nil {
		log.Errorf("unpublishCipherBlockStatus(%s) not found", key)
		return
	}
	pub.Unpublish(key)
}

func domCfgFilename(appNum int) string {
	return domDirname + "/dom" + strconv.Itoa(appNum) + ".cfg"
}

// Notify simple struct to pass notification messages
type Notify struct{}

type channels struct {
	configChannel chan<- Notify
	cpuChannel    chan<- Notify
}

// We have one goroutine per provisioned domU object.
// Channel is used to send notifications about config (add and updates)
// Channel is closed when the object is deleted
// The go-routine owns writing status for the object
// The key in the map is the objects Key() - UUID in this case
type handlers map[string]channels

var handlerMap handlers

// handlerMapLock guards handlerMap. The map is created and torn down from the
// pubsub goroutine (handleDomainCreate/Delete) but read from every per-domain
// goroutine, because notifyCPUHandlers fans out from whichever domain just
// took or gave back CPUs. Without the lock that is both a map race and a send
// on a channel handleDomainDelete may have just closed.
var handlerMapLock sync.Mutex

func handlersInit() {
	handlerMap = make(handlers)
}

// notifyCPUHandlers wakes every domain handler to bring its workload in line
// with a placement change (refreshPlacement). A wakeup is only a hint: the
// handler re-derives everything from the current state, on the next tick if it
// misses this one.
func notifyCPUHandlers() {
	handlerMapLock.Lock()
	defer handlerMapLock.Unlock()
	for _, handler := range handlerMap {
		select {
		case handler.cpuChannel <- Notify{}:
		default:
			// A wakeup is already queued, which covers this one.
		}
	}
}

// Wrappers around handleCreate, handleModify, and handleDelete

// Determine whether it is an create or modify
func handleDomainModify(ctxArg interface{}, key string, configArg interface{},
	oldConfigArg interface{}) {

	log.Functionf("handleDomainModify(%s)", key)
	ctx := ctxArg.(*domainContext)
	config := configArg.(types.DomainConfig)
	ctx.cpuPlacement.inputsChanged(ctx)
	handlerMapLock.Lock()
	h, ok := handlerMap[config.Key()]
	handlerMapLock.Unlock()
	if !ok {
		log.Fatalf("handleDomainModify called on config that does not exist")
	}
	select {
	case h.configChannel <- Notify{}:
		log.Functionf("handleDomainModify(%s) sent notify", key)
	default:
		// handler is slow
		log.Warnf("handleDomainModify(%s) NOT sent notify. Slow handler?", key)
	}
}

func handleDomainCreate(ctxArg interface{}, key string, configArg interface{}) {

	log.Functionf("handleDomainCreate(%s)", key)
	ctx := ctxArg.(*domainContext)
	config := configArg.(types.DomainConfig)
	ctx.cpuPlacement.inputsChanged(ctx)
	handlerMapLock.Lock()
	h, ok := handlerMap[config.Key()]
	if ok {
		handlerMapLock.Unlock()
		log.Fatalf("handleDomainCreate called on config that already exists")
	}
	hConfig := make(chan Notify, 1)
	hCPU := make(chan Notify, 1)
	h1 := channels{configChannel: hConfig, cpuChannel: hCPU}
	handlerMap[config.Key()] = h1
	handlerMapLock.Unlock()
	log.Functionf("Creating %s at %s", "runHandler", agentlog.GetMyStack())
	go runHandler(ctx, key, hConfig, hCPU)
	h = h1
	select {
	case h.configChannel <- Notify{}:
		log.Functionf("handleDomainCreate(%s) sent notify", key)
	default:
		// Shouldn't happen since we just created channel
		log.Fatalf("handleDomainCreate(%s) NOT sent notify", key)
	}
}

func handleDomainDelete(ctxArg interface{}, key string,
	configArg interface{}) {

	log.Functionf("handleDomainDelete(%s)", key)
	// delete the specific cipher block status
	ctx := ctxArg.(*domainContext)
	config := configArg.(types.DomainConfig)
	// only when contains cloud-init user data (plain or cipher)
	if config.IsCipher || config.CloudInitUserData != nil {
		unpublishCipherBlockStatus(ctx, config.Key())
	}
	ctx.cpuPlacement.inputsChanged(ctx)
	// Do we have a channel/goroutine?
	handlerMapLock.Lock()
	h, ok := handlerMap[key]
	if ok {
		log.Functionf("Closing channels")
		close(h.cpuChannel)
		close(h.configChannel)
		delete(handlerMap, key)
	}
	handlerMapLock.Unlock()
	if !ok {
		log.Tracef("handleDomainDelete: unknown %s", key)
		return
	}
	log.Functionf("handleDomainDelete(%s) done", key)
}

// Server for each domU
// Runs timer every 30 seconds to update status
func runHandler(ctx *domainContext, key string, configChannel <-chan Notify, cpuChannel <-chan Notify) {

	log.Functionf("runHandler starting")

	interval := 30 * time.Second
	maxInterval := float64(interval)
	minInterval := maxInterval * 0.3
	ticker := flextimer.NewRangeTicker(time.Duration(minInterval),
		time.Duration(maxInterval))

	// captureDone carries the result of an async guest-core capture (mode A)
	// back into this goroutine so crash policy is always applied here, never in
	// the capture goroutine. Buffered so that goroutine never blocks.
	captureDone := make(chan captureResult, 1)

	closed := false
	for !closed {
		// Watch for a mode-A crash while the domain is activated and not already
		// being handled. A nil channel (non-KVM, or already crash-frozen) never
		// fires in the select.
		var crashCh <-chan types.DomainCrashEvent
		if st := lookupDomainStatus(ctx, key); st != nil && st.Activated && st.CrashState == types.CrashNone {
			crashCh = hyper.Task(st).WatchCrash(st.DomainName)
		}
		select {
		case _, ok := <-configChannel:
			if ok {
				sub := ctx.subDomainConfig
				c, err := sub.Get(key)
				if err != nil {
					log.Errorf("runHandler no config for %s", key)
					continue
				}
				config := c.(types.DomainConfig)
				status := lookupDomainStatus(ctx, key)
				if status != nil && crashFrozen(status) {
					// A crash dump is in flight or the domain is held for
					// inspection; defer config changes so reconcile cannot
					// restart or kill the frozen qemu.
					log.Noticef("runHandler(%s): deferring config change while crash-frozen", key)
					continue
				}
				if status == nil {
					handleCreate(ctx, key, &config)
				} else {
					handleModify(ctx, key, &config, status)
				}
			} else {
				// Closed
				status := lookupDomainStatus(ctx, key)
				if status != nil {
					handleDelete(ctx, key, status)
				}
				closed = true
			}
		case _, ok := <-cpuChannel:
			if ok {
				refreshPlacement(ctx, key)
			}
		case ev := <-crashCh:
			// Mode-A crash (guest internal-error): capture the guest core
			// before any teardown, then apply policy.
			if status := lookupDomainStatus(ctx, key); status != nil {
				beginCrashCapture(ctx, status, ev, captureDone)
			}
		case res := <-captureDone:
			if status := lookupDomainStatus(ctx, key); status != nil {
				finishCrashCapture(ctx, status, res)
			}
		case <-ticker.C:
			log.Tracef("runHandler(%s) timer", key)
			status := lookupDomainStatus(ctx, key)
			if status != nil {
				switch status.CrashState {
				case types.CrashHeld:
					maybeReleaseHold(ctx, status)
				case types.CrashNone:
					verifyStatus(ctx, status)
					maybeRetry(ctx, status)
				default:
					// CrashCaptureInProgress / CrashCaptured: the capture
					// goroutine will drive finishCrashCapture; do not reconcile.
				}
			}
			refreshPlacement(ctx, key)
		}
	}
	log.Functionf("runHandler(%s) DONE", key)
}

// kubevirtStillReaping reports whether Info's HALTING means the VMIRS is
// gone but Kubernetes is still reaping its VMI and pod -- not a teardown
// yet, unlike HALTING's qemu -no-shutdown meaning on other hypervisors.
func kubevirtStillReaping(ctx *domainContext, domainStatus types.SwState, err error) bool {
	return ctx.hvTypeKube && err == nil && domainStatus == types.HALTING
}

// kubevirtDeactivateComplete reports whether an async kubevirt deactivate
// (asyncKubevirtDeactivate) has finished: the workload is absent, this is
// not a delete, and the app has not been re-activated since.
func kubevirtDeactivateComplete(ctx *domainContext, status *types.DomainStatus,
	configActivate bool, domainStatus types.SwState) bool {
	return ctx.hvTypeKube && status.Activated && !configActivate &&
		!status.PendingDelete && domainStatus == types.HALTED
}

// asyncKubevirtDeactivate reports whether doInactivate should hand this
// teardown to Kubernetes and return rather than block: a live kubevirt
// deactivate, not a delete -- handleDelete always passes impatient=true.
func asyncKubevirtDeactivate(ctx *domainContext, status *types.DomainStatus, impatient bool) bool {
	return ctx.hvTypeKube && !impatient && status.DomainId != 0
}

// taskCrashError returns the error to report for a crashed application task,
// naming the OOM killer and the cgroup's memory limit when it killed processes
// in the task's cgroup, the child of the domain's that runc runs it in.
func taskCrashError(domainName string) string {
	const restart = " - please restart application instance"
	group := hypervisor.TaskCgroup(domainName)
	events, err := cgroup.MemoryEvents(group)
	if err != nil {
		log.Functionf("taskCrashError(%s): %v", domainName, err)
	} else if n := events["oom_kill"]; n > 0 {
		var limitMiB uint64
		if limit, err := cgroup.ReadUint(group, "memory.max"); err == nil && limit != cgroup.Unlimited {
			limitMiB = limit >> 20
		}
		return fmt.Sprintf("the application reached its memory limit%s and the kernel's OOM killer killed %d of its processes%s",
			memoryLimitPhrase(limitMiB), n, restart)
	}
	return "one of the application's tasks has crashed" + restart
}

// memoryLimitPhrase returns " of <limitMiB> MiB", or "" for 0 (no limit known).
func memoryLimitPhrase(limitMiB uint64) string {
	if limitMiB == 0 {
		return ""
	}
	return fmt.Sprintf(" of %d MiB", limitMiB)
}

// Check if it is still running
func verifyStatus(ctx *domainContext, status *types.DomainStatus) {
	// Never reconcile a domain whose crash is being handled: a dump may be in
	// flight, or the domain may be held for inspection. Tearing it down here
	// would race the capture / kill the held qemu.
	if crashFrozen(status) {
		return
	}
	// Check config.Active to avoid spurious errors when shutting down
	configActivate := false
	config := lookupDomainConfig(ctx, status.Key())
	if config != nil && config.Activate {
		configActivate = true
	}

	domainID, domainStatus, err := hyper.Task(status).Info(status.DomainName)
	// HALTING here means the guest powered off on its own but the hypervisor
	// process is still paused holding resources (qemu -no-shutdown); treat it
	// like HALTED so we tear it down and free the resources rather than leaving
	// it parked. (Info only reports HALTING once the guest has actually powered
	// off, so an in-progress shutdown is not cut short.) Under kubevirt this
	// same state means the opposite thing, so kubevirtStillReaping is checked
	// first and holds instead.
	if !kubevirtStillReaping(ctx, domainStatus, err) &&
		(err != nil || domainStatus == types.HALTED || domainStatus == types.HALTING) {
		if status.Activated && configActivate {
			if err == nil {
				err = fmt.Errorf("unexpected state %s", domainStatus.String())
			}
			errStr := fmt.Sprintf("verifyStatus(%s) failed %s",
				status.Key(), err)
			log.Warnln(errStr)
			status.Activated = false
			status.State = types.HALTED

			// check if task is in the BROKEN state and kill it (later on we may do some
			// level of recovery or at least gather some intel on why and how it crashed)
			// NOTE: we don't do anything for repairing tasks in the UNKNOWN state, for those
			// the only remedy is an explicit user action (delete, restart, etc.)
			if domainStatus == types.BROKEN {
				err := fmt.Errorf("one of the %s tasks has crashed (%v)", status.Key(), err)
				log.Error(err.Error())
				// Mode B: qemu died on a fatal signal and the kernel wrote a
				// process core via core_pattern. Pick it up (compress into the
				// vault) while DomainId still holds the dead qemu's pid, before
				// the teardown below zeroes it. A non-empty path means it was a
				// qemu VM with a core; otherwise it's a plain container app.
				if corePath := pickupProcessCore(ctx, status); corePath != "" {
					status.SetErrorNow("QEMU process crashed, core dump saved")
				} else {
					status.SetErrorNow(taskCrashError(status.DomainName))
				}
				status.State = types.BROKEN
			} else {
				//schedule for retry boot
				status.BootFailed = true
				errDescription := types.ErrorDescription{
					Error:               err.Error(),
					ErrorSeverity:       types.ErrorSeverityWarning,
					ErrorRetryCondition: fmt.Sprintf("will retry in %s", time.Duration(ctx.domainBootRetryTime)*time.Second),
				}
				status.SetErrorDescription(errDescription)
			}

			// KubeVirt: publish State=BOOTING (deferring to cluster
			// recovery) rather than HALTED/BROKEN, and skip Delete/
			// Cleanup so the VMIRS is not torn down on the error path.
			// maybeRetryBoot re-invokes Start() which handles
			// IsAlreadyExists if the VMIRS is still present.
			if ctx.hvTypeKube {
				status.State = types.BOOTING
			} else {
				if err := hyper.Task(status).Delete(status.DomainName); err != nil {
					log.Errorf("failed to delete domain: %s (%v)", status.DomainName, err)
				}
				if err := hyper.Task(status).Cleanup(status.DomainName); err != nil {
					log.Errorf("failed to cleanup domain: %s (%v)", status.DomainName, err)
				}
			}
		} else if kubevirtDeactivateComplete(ctx, status, configActivate, domainStatus) {
			// doInactivate handed this teardown to Kubernetes and returned.
			// The workload is absent now, so release the resources and
			// settle the state here. DomainId has to be cleared first, or
			// doCleanup reads a live domain and records a failure instead.
			log.Noticef("verifyStatus(%s): deactivate complete, workload absent",
				status.Key())
			status.DomainId = 0
			doCleanup(ctx, status)
		}
		status.DomainId = 0
		publishDomainStatus(ctx, status)
	} else {
		if !status.Activated && domainStatus == types.RUNNING {
			log.Warnf("verifyDomain(%s) domain came back alive; id  %d",
				status.Key(), domainID)
			if status.HasError() {
				log.Noticef("verifyDomain(%s) clearing existing error: %s",
					status.Key(), status.Error)
				status.ClearError()
			}
			status.DomainId = domainID
			status.BootTime = time.Now()
			log.Noticef("Update domainId %d bootTime %s for %s",
				status.DomainId, status.BootTime.Format(time.RFC3339Nano),
				status.Key())
			status.Activated = true
			status.State = types.RUNNING
			status.KubeTrustLoggedState = 0
			publishDomainStatus(ctx, status)
		} else if status.Activated &&
			(domainStatus == types.SCHEDULING || domainStatus == types.PENDING) &&
			status.State != types.BOOTING {
			// Domain was running but has re-entered a pre-running phase
			// (e.g. virt-launcher pod stuck in Init after a reschedule).
			// Report BOOTING — the same state doActivateTail uses for this
			// transitional window — so AppInstanceStatus stops reflecting
			// stale RUNNING state. Activated=false primes the recovery path
			// to promote back to RUNNING once Info() observes RUNNING again.
			log.Noticef("verifyDomain(%s) domain rescheduling (%s): state %s -> BOOTING",
				status.Key(), domainStatus, status.State)
			status.Activated = false
			status.State = types.BOOTING
			publishDomainStatus(ctx, status)
		} else if domainID != status.DomainId {
			// XXX shutdown + create?
			log.Warnf("verifyDomain(%s) domainID changed from %d to %d",
				status.Key(), status.DomainId, domainID)
			status.DomainId = domainID
			status.BootTime = time.Now()
			log.Noticef("Update domainId %d bootTime %s for %s",
				status.DomainId, status.BootTime.Format(time.RFC3339Nano),
				status.Key())
			publishDomainStatus(ctx, status)
		}
		forgetCrashRetries(ctx, status, domainStatus)
	}
}

func maybeRetry(ctx *domainContext, status *types.DomainStatus) {
	maybeRetryConfig(ctx, status)
	maybeRetryBoot(ctx, status)
	maybeRetryAdapters(ctx, status)
}

// Retry in case of previous configuration errors
func maybeRetryConfig(ctx *domainContext, status *types.DomainStatus) {
	if !status.ConfigFailed {
		return
	}
	config := lookupDomainConfig(ctx, status.Key())
	if config == nil {
		// Odd to have status but no config
		log.Errorf("maybeRetryConfig(%s) no DomainConfig",
			status.Key())
		return
	}
	status.ConfigFailed = false
	status.PendingModify = true
	publishDomainStatus(ctx, status)
	// Update disks based on any change to volumes
	if err := configToStatus(ctx, *config, status); err != nil {
		log.Errorf("Failed to update DomainStatus from %v: %s",
			config, err)
		// will retry again later
		status.ConfigFailed = true
		status.PendingModify = false
		status.SetErrorDescription(types.ErrorDescription{Error: err.Error()})
		publishDomainStatus(ctx, status)
		return
	}
	if status.HasError() {
		log.Noticef("maybeRetryConfig(%s) clearing existing error: %s",
			status.Key(), status.Error)
		status.ClearError()
	}
	if config.Activate && !status.Activated && status.State != types.BROKEN {
		updateStatusFromConfig(status, *config)
		doActivate(ctx, *config, status)
	} else if !config.Activate {
		updateStatusFromConfig(status, *config)
	}
	status.PendingModify = false
	publishDomainStatus(ctx, status)
}

// Retry a boot after a failure.
func maybeRetryBoot(ctx *domainContext, status *types.DomainStatus) {

	if !status.BootFailed {
		return
	}

	if status.Activated && status.BootFailed {
		log.Functionf("maybeRetryBoot(%s) clearing bootFailed since Activated",
			status.Key())
		status.BootFailed = false
		publishDomainStatus(ctx, status)
		return
	}
	config := lookupDomainConfig(ctx, status.Key())
	if config == nil {
		// Odd to have status but no config
		log.Errorf("maybeRetryBoot(%s) no DomainConfig",
			status.Key())
		return
	}
	if !config.Activate {
		log.Errorf("maybeRetryBoot(%s) Config not Activate - nothing to do",
			status.Key())
		status.BootFailed = false
		publishDomainStatus(ctx, status)
		return
	}

	t := time.Now()
	elapsed := t.Sub(status.ErrorTime)
	timeLimit := time.Duration(ctx.domainBootRetryTime) * time.Second
	if elapsed < timeLimit {
		log.Functionf("maybeRetryBoot(%s) %d remaining",
			status.Key(),
			(timeLimit-elapsed)/time.Second)
		return
	}
	log.Noticef("maybeRetryBoot(%s) after %s at %v",
		status.Key(), status.Error, status.ErrorTime)

	if status.HasError() {
		log.Noticef("maybeRetryBoot(%s) clearing existing error: %s",
			status.Key(), status.Error)
		status.ClearError()
	}

	filename := domCfgFilename(config.AppNum)
	file, err := os.Create(filename)
	if err != nil {
		//it is retry, so omit error
		log.Error("os.Create for ", filename, err)
	}
	defer file.Close()

	// setup Windows OEM license key if enabled
	if config.EnableOemWinLicenseKey {
		getDmiSystemInfo(&config.OemWindowsLicenseKeyInfo.SystemInfo)
		err = hyper.Task(status).OemWindowsLicenseKeySetup(&config.OemWindowsLicenseKeyInfo)
		if err != nil {
			// let the VM to boot and just log the error? or terminate?
			log.Errorf("Failed to setup Windows OEM license key for %s: %s", status.DomainName, err)
			status.PassthroughWindowsLicenseKey = false
		} else {
			status.PassthroughWindowsLicenseKey = true
		}
	}

	if config.DisableVirtualTPM {
		log.Warnf("vTPM is disabled for %s by user request", status.DomainName)
		status.VirtualTPM = false
	} else {
		wp := &types.WatchdogParam{Ps: ctx.ps, AgentName: agentName, WarnTime: warningTime, ErrTime: errorTime}
		err = setupVirtualTPM(hyper.Task(status), status.DomainName, wp, vtpmRetryDelay)
		if err == nil {
			status.VirtualTPM = true
			defer func(status *types.DomainStatus, wp *types.WatchdogParam) {
				// this means we failed to boot the VM.
				if !status.Activated {
					log.Noticef("Failed to activate domain: %s, terminating vTPM", status.DomainName)
					if err := hyper.Task(status).VirtualTPMTerminate(status.DomainName, wp); err != nil {
						// this is not a critical failure so just log it
						log.Errorf("Failed to terminate vTPM for %s: %s", status.DomainName, err)
					}
				}
			}(status, wp)
		} else {
			status.VirtualTPM = false
			if !errors.Is(err, hypervisor.ErrVirtualTPMUnsupported) {
				log.Errorf("Failed to setup vTPM for %s: %s", status.DomainName, err)
				status.BootFailed = true
				status.SetErrorNow(err.Error())
				publishDomainStatus(ctx, status)
				return
			}
		}
	}

	// Other workloads may have taken or released CPUs since the first attempt.
	if ctx.cpuPinningSupported {
		ctx.cpuPlacement.followHousekeeping(status)
	}
	globalConfig := agentlog.GetGlobalConfig(log, ctx.subGlobalConfig)
	if err := hyper.Task(status).Setup(*status, *config, ctx.assignableAdapters, globalConfig, file); err != nil {
		//it is retry, so omit error
		log.Errorf("Failed to create DomainStatus from %+v: %s",
			config, err)
	}

	status.TriedCount++

	ctx.createSema.V(1)
	domainID, err := DomainCreate(ctx, *status)
	ctx.createSema.P(1)
	if err != nil {
		log.Errorf("maybeRetryBoot DomainCreate for %s: %s",
			status.DomainName, err)
		status.BootFailed = true
		status.SetErrorNow(err.Error())
		publishDomainStatus(ctx, status)
		return
	}
	status.BootFailed = false
	doActivateTail(ctx, status, domainID)
	publishDomainStatus(ctx, status)
	log.Functionf("maybeRetryBoot(%s) DONE for %s",
		status.Key(), status.DisplayName)
}

// Retry assigning adapters after a failure.
func maybeRetryAdapters(ctx *domainContext, status *types.DomainStatus) {

	if !status.AdaptersFailed {
		return
	}
	if status.Activated && status.AdaptersFailed {
		log.Functionf("maybeRetryAdapters(%s) clearing adaptersFailed since Activated",
			status.Key())
		status.AdaptersFailed = false
		publishDomainStatus(ctx, status)
		return
	}
	config := lookupDomainConfig(ctx, status.Key())
	if config == nil {
		// Odd to have status but no config
		log.Errorf("maybeRetryAdapters(%s) no DomainConfig",
			status.Key())
		return
	}
	if !config.Activate {
		log.Errorf("maybeRetryAdapters(%s) Config not Activate - nothing to do",
			status.Key())
		status.AdaptersFailed = false
		publishDomainStatus(ctx, status)
		return
	}
	log.Noticef("maybeRetryAdapters(%s) after %s at %v",
		status.Key(), status.Error, status.ErrorTime)

	// Write any Location so that it can later be deleted based on status
	publishDomainStatus(ctx, status)
	doActivate(ctx, *config, status)
	// work done
	publishDomainStatus(ctx, status)
	log.Functionf("maybeRetryAdapters(%s) DONE for %s",
		status.Key(), status.DisplayName)
}

// Callers must be careful to publish any changes to DomainStatus
func lookupDomainStatus(ctx *domainContext, key string) *types.DomainStatus {

	pub := ctx.pubDomainStatus
	st, _ := pub.Get(key)
	if st == nil {
		log.Functionf("lookupDomainStatus(%s) not found", key)
		return nil
	}
	status := st.(types.DomainStatus)
	return &status
}

// lookupDomainStatusByUUID ignores the version part of the key
func lookupDomainStatusByUUID(ctx *domainContext, uuid uuid.UUID) *types.DomainStatus {

	pub := ctx.pubDomainStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.DomainStatus)
		if status.UUIDandVersion.UUID == uuid {
			return &status
		}
	}
	return nil
}

func lookupDomainConfig(ctx *domainContext, key string) *types.DomainConfig {

	sub := ctx.subDomainConfig
	c, _ := sub.Get(key)
	if c == nil {
		log.Functionf("lookupDomainConfig(%s) not found", key)
		return nil
	}
	config := c.(types.DomainConfig)
	return &config
}

// setCgroupCpuset writes the CPUs a domain starts on into the cgroup of the
// running domain: status.DomainName, which a later config version does not
// change.
func setCgroupCpuset(config *types.DomainConfig, status *types.DomainStatus) error {
	group := hypervisor.DomainCgroup(status.DomainName)
	if _, err := os.Stat(cgroup.Path(group, "")); err != nil {
		// It's still not an error, since the path may still not exist
		log.Warnf("Failed to find cgroups directory for %s", config.DisplayName)
		return nil
	}
	cpus := status.StartCPUs()
	if err := cgroup.WriteCPUs(group, cpus); err != nil {
		log.Warnf("Failed to update CPU set for %s: %v", config.DisplayName, err)
		return err
	}
	log.Functionf("Adjust the cgroups cpuset of %s to %v", config.DisplayName, cpus)
	return nil
}

// setIOCPUs moves the emulator and IO threads of a workload under
// io_placement=housekeeping onto cpus, reporting whether its status changed. On
// a failed cgroup write the status keeps the set the threads still run on, and
// the next refresh tries again.
func setIOCPUs(config *types.DomainConfig, status *types.DomainStatus, cpus []uint32) bool {
	a := status.Placement.Assigned
	a.IOCPUs = cpus
	if err := hypervisor.SetIOCPUs(status.DomainName, a); err != nil {
		log.Warnf("CPU placement: failed to move the IO threads of %s onto %v, "+
			"which can affect the isolation of other workloads: %v",
			config.DisplayName, cpus, err)
		return false
	}
	status.Placement.Assigned = a
	status.VmConfig.CPUs = a.DomainCPUs()
	return true
}

// setSharedCPUs moves a workload without CPUs of its own onto cpus, reporting
// whether its status changed. On a failed cgroup write the status keeps the set
// the workload still runs on, and the next refresh tries again.
func setSharedCPUs(config *types.DomainConfig, status *types.DomainStatus, cpus []uint32) bool {
	previous := status.VmConfig.CPUs
	status.VmConfig.CPUs = cpus
	if err := setCgroupCpuset(config, status); err != nil {
		log.Warnf("failed to redistribute CPUs in %s, which can affect the "+
			"inter-VM isolation: %v", config.DisplayName, err)
		status.VmConfig.CPUs = previous
		return false
	}
	return true
}

func handleCreate(ctx *domainContext, key string, config *types.DomainConfig) {

	log.Functionf("handleCreate(%v) for %s",
		config.UUIDandVersion, config.DisplayName)
	log.Tracef("DomainConfig %+v", config)

	// Start by marking with PendingAdd
	status := types.DomainStatus{
		UUIDandVersion: config.UUIDandVersion,
		PendingAdd:     true,
		DisplayName:    config.DisplayName,
		DomainName:     config.GetTaskName(),
		AppNum:         config.AppNum,
		PurgeCounter:   config.PurgeCounter,
		RestartCounter: config.RestartCounter,
		DisableLogs:    config.DisableLogs,
		State:          types.INSTALLED,
		VmConfig:       config.VmConfig,
		Service:        config.Service,
		NodeName:       ctx.nodeName,
		DeploymentType: config.DeploymentType,
	}

	status.VmConfig.CPUs = make([]uint32, 0)

	// Note that the -emu interface doesn't exist until after boot of the domU, but we
	// initialize the VifList here with the VifUsed.
	status.VifList = fillVifUsed(config.VifList)

	publishDomainStatus(ctx, &status)
	log.Functionf("handleCreate(%v) set domainName %s for %s",
		config.UUIDandVersion, status.DomainName,
		config.DisplayName)

	if err := configToStatus(ctx, *config, &status); err != nil {
		log.Errorf("Failed to create DomainStatus from %+v: %s",
			config, err)
		status.PendingAdd = false
		// will retry in maybeRetryConfig
		status.ConfigFailed = true
		status.SetErrorNow(err.Error())
		publishDomainStatus(ctx, &status)
		return
	}

	// Write any Location so that it can later be deleted based on status
	publishDomainStatus(ctx, &status)

	if config.Activate {
		doActivate(ctx, *config, &status)
	}
	// work done
	status.PendingAdd = false
	publishDomainStatus(ctx, &status)
	log.Functionf("handleCreate(%v) DONE for %s",
		config.UUIDandVersion, config.DisplayName)
}

// returns a map of PciLong to *types.IoBundle
func usbControllersWithoutPCIReserve(ioBundles []types.IoBundle) map[string][]*types.IoBundle {
	ret := make(map[string][]*types.IoBundle, 0)

	usbControllerGroups := make(map[string][]*types.IoBundle) // assigngrp -> iobundle

	for i, ioBundle := range ioBundles {
		if !ioBundle.IsUSBController() {
			continue
		}

		if usbControllerGroups[ioBundle.AssignmentGroup] == nil {
			usbControllerGroups[ioBundle.AssignmentGroup] = make([]*types.IoBundle, 0)
		}

		usbControllerGroups[ioBundle.AssignmentGroup] = append(usbControllerGroups[ioBundle.AssignmentGroup], &ioBundles[i])
	}

	for _, ioBundle := range ioBundles {
		if ioBundle.UsbAddr == "" && ioBundle.UsbProduct == "" && ioBundle.Type != types.IoUSBDevice {
			continue
		}

		if ioBundle.ParentAssignmentGroup == "" {
			ret = make(map[string][]*types.IoBundle, 0)

			for i, usbControllers := range usbControllerGroups {
				for j, usbController := range usbControllers {
					if ret[usbController.PciLong] == nil {
						ret[usbController.PciLong] = make([]*types.IoBundle, 0)
					}

					ret[usbController.PciLong] = append(ret[usbController.PciLong], usbControllerGroups[i][j])
				}
			}

			return ret
		}

		if usbControllerGroups[ioBundle.ParentAssignmentGroup] != nil {
			for i, usbController := range usbControllerGroups[ioBundle.ParentAssignmentGroup] {
				if ret[usbController.PciLong] == nil {
					ret[usbController.PciLong] = make([]*types.IoBundle, 0)
				}

				ret[usbController.PciLong] = append(ret[usbController.PciLong], usbControllerGroups[ioBundle.ParentAssignmentGroup][i])
			}
		}
	}

	return ret
}

// doAssignAdaptersToDomain assigns IO adapters to the newly created domain.
// Note that the adapters are already reserved for the domain using reserveAdapters (UsedByUUID is set).
func doAssignIoAdaptersToDomain(ctx *domainContext, config types.DomainConfig,
	status *types.DomainStatus) error {

	publishAssignableAdapters := false
	var assignmentsPci []string
	var assignmentsUsb []string
	for _, adapter := range config.IoAdapterList {
		log.Functionf("doAssignIoAdaptersToDomain processing adapter %d %s",
			adapter.Type, adapter.Name)

		aa := ctx.assignableAdapters
		list := aa.LookupIoBundleAny(adapter.Name)
		// We reserved it in reserveAdapters so nobody could have stolen it
		if len(list) == 0 {
			log.Fatalf("doAssignIoAdaptersToDomain IoBundle disappeared %d %s for %s",
				adapter.Type, adapter.Name, status.DomainName)
		}
		for _, ib := range list {
			if ib == nil {
				continue
			}
			log.Functionf("doAssignIoAdaptersToDomain processing adapter %d %s phylabel %s",
				adapter.Type, adapter.Name, ib.Phylabel)
			if ib.UsedByUUID != config.UUIDandVersion.UUID {
				log.Fatalf("doAssignIoAdaptersToDomain IoBundle stolen by %s: %d %s for %s",
					ib.UsedByUUID, adapter.Type, adapter.Name,
					status.DomainName)
			}
			if ib.IsPort {
				log.Fatalf("doAssignIoAdaptersToDomain IoBundle stolen by zedrouter: %d %s for %s",
					adapter.Type, adapter.Name,
					status.DomainName)
			}
			// Also checked in reserveAdapters. Check here in case there was a late error.
			if errStr := ib.Error.HardErrorString(); errStr != "" {
				return errors.New(errStr)
			}
			if ib.UsbAddr != "" {
				log.Functionf("Assigning %s (%s) to %s",
					ib.Phylabel, ib.UsbAddr, status.DomainName)
				assignmentsUsb = addNoDuplicate(assignmentsUsb, ib.UsbAddr)
			} else if ib.PciLong != "" && config.VirtualizationMode == types.NOHYPER && ib.Type == types.IoNetEth {
				// NOHYPE containers cannot do PCI passthrough (no shim VM).
				// For kube we use Multus/NAD; for non-kube we move the
				// physical interface into the container's network namespace
				// via an OCI prestart hook (direct-net.sh).
				//
				// The adapter may already be bound to vfio-pci from the
				// early pciback assignment in updatePortAndPciBackIoMember.
				// Release it so the original network driver rebinds and
				// the kernel interface (e.g. eth1) reappears.
				if ib.IsPCIBack {
					log.Noticef("doAssignIoAdaptersToDomain: releasing %s (%s) from pciback for NOHYPE IoNetEth",
						ib.Phylabel, ib.PciLong)
					// Use PCIReleaseGeneric directly instead of hyper.PCIRelease
					// because the containerd hypervisor's PCIRelease is a no-op
					// (just bookkeeping) — it does not actually unbind vfio-pci
					// via sysfs.  We need the real sysfs operations regardless
					// of which hypervisor is active.
					if err := hypervisor.PCIReleaseGeneric(ib.PciLong); err != nil {
						log.Errorf("doAssignIoAdaptersToDomain: PCIRelease failed for %s: %v", ib.PciLong, err)
						return fmt.Errorf("failed to release %s from pciback for NOHYPE: %v",
							ib.Phylabel, err)
					}
					ib.IsPCIBack = false
					publishAssignableAdapters = true
					// Wait for the network driver to rebind and the
					// interface to reappear after releasing from vfio-pci.
					// Poll by PCI address rather than interface name because
					// after unbind+rebind the kernel may assign a different
					// name (e.g. eth2 instead of eth1).
					actualIfname, err := waitForPCINetworkInterface(ib.PciLong, 10*time.Second)
					if err != nil {
						log.Warnf("doAssignIoAdaptersToDomain: interface for %s (%s) did not appear after PCIRelease: %v",
							ib.Phylabel, ib.PciLong, err)
					} else if actualIfname != ib.Ifname {
						// The kernel assigned a different name after driver
						// rebind.  Rename it back to the expected name so the
						// OCI prestart hook (direct-net.sh) can find it.
						log.Noticef("doAssignIoAdaptersToDomain: interface for %s reappeared as %s, renaming to %s",
							ib.PciLong, actualIfname, ib.Ifname)
						types.IfRename(log, actualIfname, ib.Ifname)
					}
				}
				log.Noticef("doAssignIoAdaptersToDomain: skip PCI assign for NOHYPE IoNetEth %s (%s)",
					ib.Phylabel, ib.PciLong)
			} else if ib.PciLong != "" && !ib.IsPCIBack {
				log.Functionf("Assigning %s (%s) to %s",
					ib.Phylabel, ib.PciLong, status.DomainName)
				assignmentsPci = addNoDuplicate(assignmentsPci, ib.PciLong)
				ib.IsPCIBack = true
			}
		}
		publishAssignableAdapters = publishAssignableAdapters || len(assignmentsUsb) > 0 || len(assignmentsPci) > 0
	}

	// The host framebuffer drivers keep the boot framebuffer - which for an
	// iGPU lives in its stolen memory - mapped and in use. Detach the console
	// from the display before the adapter is bound to vfio-pci, no matter what
	// debug.enable.vga says; updateVgaAccess brings it back once the app
	// releases the adapter.
	if bootVgaAssignedToApp(ctx) {
		log.Noticef("doAssignIoAdaptersToDomain: boot VGA assigned to %s, "+
			"detaching the host console framebuffer", status.DomainName)
		vgaConsoleOff()
	}

	for i, long := range assignmentsPci {
		err := hyper.PCIReserve(long)
		if err != nil {
			// Undo what we assigned
			for j, long := range assignmentsPci {
				if j >= i {
					break
				}
				hyper.PCIRelease(long)
			}
			if publishAssignableAdapters {
				ctx.publishAssignableAdapters()
			}
			return err
		}
	}
	checkIoBundleAll(ctx)
	if publishAssignableAdapters {
		ctx.publishAssignableAdapters()
	}
	return nil
}

func getVersionFromMetaFile(path string) (uint64, error) {
	var curCIVersion uint64

	// read cloud init version from the meta-data file
	metafile, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("Failed to open meta-data file: %s", err)
	}
	scanner := bufio.NewScanner(metafile)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "instance-id:") {
			parts := strings.Split(line, "/")
			if len(parts) >= 2 {
				curCIVersion, err = strconv.ParseUint(parts[1], 10, 32)
				if err != nil {
					return 0, fmt.Errorf("Failed to parse cloud init version: %s", err.Error())
				}
				return curCIVersion, nil
			}
		}
	}

	// Check for scanner errors.
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("Reading the file failed: %s", err.Error())
	}

	return 0, errors.New("Version not found in meta-data file")
}

func doActivate(ctx *domainContext, config types.DomainConfig,
	status *types.DomainStatus) {

	log.Functionf("doActivate(%v) for %s",
		config.UUIDandVersion, config.DisplayName)

	// What can fail and be retried is checked before CPUs are placed, so that
	// a workload waiting for an adapter or a disk does not take CPUs and give
	// them back on every retry.
	if errDescription := checkAdapters(ctx, config); errDescription != nil {
		adaptersFailed(ctx, config, status, *errDescription)
		return
	}
	if err := checkDiskFormats(status.DiskStatusList); err != nil {
		log.Errorf("Failed to check disk format: %v", err.Error())
		// The disk format can still be settling. DiskConfig carries
		// the format that volumemgr had recorded when zedmanager
		// published this config, and a cluster volume reads as its
		// content format until the PVC exists. So this is not final:
		// mark it, and maybeRetryConfig reads the disks again and
		// retries. Without this the app stays down for good, even
		// after the format is right.
		status.Placement.Wait = types.CPUWait{}
		status.ConfigFailed = true
		status.SetErrorNow(err.Error())
		return
	}

	if ctx.cpuPinningSupported {
		if err := ctx.cpuPlacement.assign(ctx, &config, status); err != nil {
			var waiting *placementWaiting
			if errors.As(err, &waiting) {
				// Not a refusal: refreshPlacement retries as the holders leave
				// or the demand set completes.
				if !slices.Equal(status.Placement.Wait.Holders, waiting.holders) ||
					status.Placement.Wait.AppSet != waiting.appSet {
					log.Noticef("CPU placement: %s is %v", config.DisplayName, waiting)
					since := status.Placement.Wait.Since
					if !status.Placement.Wait.Waiting() {
						since = time.Now()
					}
					status.Placement.Wait = types.CPUWait{Holders: waiting.holders,
						AppSet: waiting.appSet, Since: since}
					publishDomainStatus(ctx, status)
				}
				return
			}
			log.Warnf("failed to assign CPUs for %s err %v", config.DisplayName, err)
			// Neither BootFailed nor ConfigFailed: like a workload whose PCI
			// device is missing, a workload refused CPUs stays down until an
			// explicit action, so no retry path may restart it. A stale
			// AdaptersFailed would have maybeRetryAdapters re-enter here.
			status.Placement.Wait = types.CPUWait{}
			status.AdaptersFailed = false
			var refusal *placementError
			if errors.As(err, &refusal) {
				refuseCPUs(status, refusal)
			} else {
				status.SetErrorDescription(types.ErrorDescription{Error: err.Error()})
			}
			publishDomainStatus(ctx, status)
			return
		}
		status.Placement.Wait = types.CPUWait{}
		log.Functionf("CPUs for %s assigned: %v", config.DisplayName, status.VmConfig.CPUs)
	}

	if errDescription := reserveAdapters(ctx, config); errDescription != nil {
		adaptersFailed(ctx, config, status, *errDescription)
		return
	}
	status.AdaptersFailed = false
	if status.HasError() {
		log.Noticef("maybeRetryAdapters(%s) clearing existing error: %s",
			status.Key(), status.Error)
		status.ClearError()
	}

	// We now have reserved all of the IoAdapters
	status.IoAdapterList = config.IoAdapterList

	// Assign any I/O devices
	if err := doAssignIoAdaptersToDomain(ctx, config, status); err != nil {
		adaptersFailed(ctx, config, status, types.ErrorDescription{Error: err.Error()})
		return
	}
	// Finish preparing for container runtime.
	for _, ds := range status.DiskStatusList {
		switch ds.Format {
		case zconfig.Format_FmtUnknown:
			// do nothing
		case zconfig.Format_CONTAINER:
			if ctx.hvTypeKube {
				// do nothing. In Kubevirt eve we convert the container content to PVC in volumemanager.
				continue
			}
			snapshotID := containerd.GetSnapshotID(ds.FileLocation)
			rootPath := cas.GetRoofFsPath(ds.FileLocation)
			if err := ctx.casClient.MountSnapshot(snapshotID, rootPath); err != nil {
				err := fmt.Errorf("doActivate: Failed mount snapshot: %s for %s. Error %s",
					snapshotID, config.UUIDandVersion.UUID, err)
				log.Error(err.Error())
				status.SetErrorNow(err.Error())
				ctx.cpuPlacement.release(ctx, status)
				return
			}

			metadataPath := filepath.Join(rootPath, "meta-data")

			// get current cloud init version
			curCIVersion, err := getVersionFromMetaFile(metadataPath)
			if err != nil {
				curCIVersion = 0 // make sure the cloud init config gets executed
			}

			// get new cloud init version
			newCIVersion, err := strconv.ParseUint(getCloudInitVersion(config), 10, 32)
			if err != nil {
				log.Error("Failed to parse cloud init version: ", err)
				newCIVersion = curCIVersion + 1 // make sure the cloud init config gets executed
			}

			if curCIVersion < newCIVersion {
				log.Notice("New cloud init config detected - applying")

				// write meta-data file
				versionString := fmt.Sprintf("instance-id: %s/%s\n", config.UUIDandVersion.UUID.String(), getCloudInitVersion(config))
				err = fileutils.WriteRename(metadataPath, []byte(versionString))
				if err != nil {
					err := fmt.Errorf("doActivate: Failed to write cloud-init metadata file. Error %s", err)
					log.Error(err.Error())
					status.SetErrorNow(err.Error())
					ctx.cpuPlacement.release(ctx, status)
					return
				}

				// apply cloud init config
				for _, writableFile := range status.WritableFiles {
					err := cloudconfig.WriteFile(log, writableFile, rootPath)
					if err != nil {
						err := fmt.Errorf("doActivate: Failed to apply cloud-init config. Error %s", err)
						log.Error(err.Error())
						status.SetErrorNow(err.Error())
						ctx.cpuPlacement.release(ctx, status)
						return
					}
				}
			}
		default:
			// Checked by checkDiskFormats.
		}
	}

	filename := domCfgFilename(config.AppNum)
	file, err := os.Create(filename)
	if err != nil {
		log.Fatal("os.Create for ", filename, err)
	}
	defer file.Close()

	// setup Windows OEM license key if enabled
	if config.EnableOemWinLicenseKey {
		getDmiSystemInfo(&config.OemWindowsLicenseKeyInfo.SystemInfo)
		err = hyper.Task(status).OemWindowsLicenseKeySetup(&config.OemWindowsLicenseKeyInfo)
		if err != nil {
			// let the VM to boot and just log the error? or terminate?
			log.Errorf("Failed to setup Windows OEM license key for %s: %s", status.DomainName, err)
			status.PassthroughWindowsLicenseKey = false
		} else {
			status.PassthroughWindowsLicenseKey = true
		}
	}

	if config.DisableVirtualTPM {
		log.Warnf("vTPM is disabled for %s by user request", status.DomainName)
		status.VirtualTPM = false
	} else {
		wp := &types.WatchdogParam{Ps: ctx.ps, AgentName: agentName, WarnTime: warningTime, ErrTime: errorTime}
		err = setupVirtualTPM(hyper.Task(status), status.DomainName, wp, vtpmRetryDelay)
		if err == nil {
			status.VirtualTPM = true
			defer func(status *types.DomainStatus, wp *types.WatchdogParam) {
				// this means we failed to boot the VM.
				if !status.Activated {
					log.Noticef("Failed to activate domain: %s, terminating vTPM", status.DomainName)
					if err := hyper.Task(status).VirtualTPMTerminate(status.DomainName, wp); err != nil {
						// this is not a critical failure so just log it
						log.Errorf("Failed to terminate vTPM for %s: %s", status.DomainName, err)
					}
				}
			}(status, wp)
		} else {
			status.VirtualTPM = false
			if !errors.Is(err, hypervisor.ErrVirtualTPMUnsupported) {
				log.Errorf("Failed to setup vTPM for %s: %s", status.DomainName, err)
				// Keep the reserved resources for the existing boot-retry path.
				status.BootFailed = true
				status.SetErrorNow(err.Error())
				publishDomainStatus(ctx, status)
				return
			}
		}
	}

	globalConfig := agentlog.GetGlobalConfig(log, ctx.subGlobalConfig)
	if err := hyper.Task(status).Setup(*status, config, ctx.assignableAdapters, globalConfig, file); err != nil {
		log.Errorf("Failed to create DomainStatus from %+v: %s",
			config, err)
		status.SetErrorNow(err.Error())
		ctx.cpuPlacement.release(ctx, status)
		return
	}

	status.TriedCount = 0
	status.CrashRetries = 0
	var domainID int
	// Invoke domain create; try 3 times with a timeout
	for {
		status.TriedCount++
		var err error
		ctx.createSema.V(1)
		domainID, err = DomainCreate(ctx, *status)
		ctx.createSema.P(1)
		if err == nil {
			break
		}
		if status.TriedCount >= 3 {
			log.Errorf("DomainCreate for %s: %s", status.DomainName, err)
			status.BootFailed = true
			status.SetErrorNow(err.Error())
			// The CPUs stay held, as the adapters do: maybeRetryBoot creates the
			// domain again from this status. doInactivate releases them.
			publishDomainStatus(ctx, status)
			return
		}
		log.Warnf("Retry domain create for %s: failed %s",
			status.DomainName, err)
		publishDomainStatus(ctx, status)
		time.Sleep(5 * time.Second)
	}
	if ctx.cpuPinningSupported {
		if err := setCgroupCpuset(&config, status); err != nil {
			log.Errorf("Failed to set CPUs for %s: %s", config.DisplayName, err)
			errDescription := types.ErrorDescription{Error: err.Error()}
			status.SetErrorDescription(errDescription)
			publishDomainStatus(ctx, status)
		}
	}

	status.BootFailed = false
	doActivateTail(ctx, status, domainID)
}

// adaptersFailed records that config's IO adapters could not be reserved or
// assigned: the workload gives back what it holds, and maybeRetryAdapters
// retries when the adapters change.
func adaptersFailed(ctx *domainContext, config types.DomainConfig,
	status *types.DomainStatus, errDescription types.ErrorDescription) {
	log.Errorf("Failed to reserve or assign adapters for %s: %s",
		config.Key(), errDescription.Error)
	status.PendingAdd = false
	status.Placement.Wait = types.CPUWait{}
	status.SetErrorDescription(errDescription)
	status.AdaptersFailed = true
	ctx.cpuPlacement.release(ctx, status)
	publishDomainStatus(ctx, status)
	releaseAdapters(ctx, config.IoAdapterList, config.UUIDandVersion.UUID,
		nil)
	status.IoAdapterList = nil
}

// checkDiskFormats reports the first disk whose format on the device is not the
// one in its config. Container disks are mounted, not checked.
func checkDiskFormats(disks []types.DiskStatus) error {
	for _, ds := range disks {
		if ds.Format == zconfig.Format_FmtUnknown || ds.Format == zconfig.Format_CONTAINER {
			continue
		}
		format, err := utils.GetVolumeFormat(log, ds.FileLocation)
		if err != nil {
			return err
		}
		if format != ds.Format {
			return fmt.Errorf("Disk format mismatch, format in config %v and output of qemu-img/zfs get %v\n"+
				"Note: Format mismatch may be because of disk corruption also.",
				ds.Format, format)
		}
	}
	return nil
}

func doActivateTail(ctx *domainContext, status *types.DomainStatus,
	domainID int) {

	log.Functionf("created domainID %d for %s", domainID, status.DomainName)
	status.DomainId = domainID
	status.BootTime = time.Now()
	log.Functionf("Set domainId %d bootTime %s for %s",
		status.DomainId, status.BootTime.Format(time.RFC3339Nano),
		status.Key())
	status.State = types.BOOTING
	publishDomainStatus(ctx, status)

	err := hyper.Task(status).Start(status.DomainName)
	if err != nil {
		log.Errorf("domain start for %s: %s", status.DomainName, err)
		status.SetErrorNow(err.Error())

		if !ctx.hvTypeKube {
			// Delete
			if err := hyper.Task(status).Delete(status.DomainName); err != nil {
				log.Errorf("failed to delete domain: %s (%v)", status.DomainName, err)
			}
			// Cleanup
			if err := hyper.Task(status).Cleanup(status.DomainName); err != nil {
				log.Errorf("failed to cleanup domain: %s (%v)", status.DomainName, err)
			}
		} else {
			log.Warnf("doActivateTail(%s) KubeVirt Start failed; "+
				"skipping Delete/Cleanup to preserve cluster state",
				status.DomainName)
		}

		// Set BootFailed to cause retry
		status.BootFailed = true
		status.State = types.BROKEN
		return
	}
	// The -emu interfaces were most likely created as result of the boot so we
	// update VifUsed here.
	status.VifList = checkIfEmu(status.VifList)

	status.State = types.RUNNING
	var state types.SwState
	// If status is unknown, get info again for some retries and if it will not be activated return error.
	for retry := 0; retry < unknownStateRetries; retry++ {
		ctx.ps.StillRunning(agentName, warningTime, errorTime)
		domainID, state, err = hyper.Task(status).Info(status.DomainName)
		if err != nil || state != types.UNKNOWN {
			break
		}
		log.Warnf("doActivateTail(%v) for %s: state is UNKNOWN, retry %d", status.UUIDandVersion, status.DisplayName, retry)
		time.Sleep(2 * time.Second)
	}

	// if the state is still unknown after the retries we set an error, because we
	// cannot guarantee that the domain is running.
	if state == types.UNKNOWN && err == nil {
		err = fmt.Errorf("The domain state is still unknown after %d retries", unknownStateRetries)
	}

	if err != nil || (ctx.hvTypeKube && state != types.RUNNING) {
		if ctx.hvTypeKube {
			// VMIRS exists in cluster; VMI may be PENDING/SCHEDULING/UNKNOWN.
			// Leave Activated=false so verifyStatus recovery block promotes
			// to RUNNING once Info() observes RUNNING on a later tick.
			// Log only on state transitions to avoid per-retry-tick spam.
			if status.KubeTrustLoggedState != state {
				log.Noticef("doActivateTail(%v) KubeVirt domain %s state %s "+
					"after Start; trusting cluster to recover (err=%v)",
					status.UUIDandVersion, status.DisplayName,
					state.String(), err)
				status.KubeTrustLoggedState = state
			}
			status.Activated = false
			status.State = types.BOOTING
			publishDomainStatus(ctx, status)
			return
		} else {
			// Immediate failure treat as above
			status.BootFailed = true
			status.State = state
			status.Activated = false
			status.SetErrorNow(err.Error())
			log.Errorf("doActivateTail(%v) failed for %s: %s",
				status.UUIDandVersion, status.DisplayName, err)

			// Delete
			if err := hyper.Task(status).Delete(status.DomainName); err != nil {
				log.Errorf("failed to delete domain: %s (%v)", status.DomainName, err)
			}
			// Cleanup
			if err := hyper.Task(status).Cleanup(status.DomainName); err != nil {
				log.Errorf("failed to cleanup domain: %s (%v)", status.DomainName, err)
			}
			return
		}
	}
	if err == nil && domainID != status.DomainId {
		status.DomainId = domainID
		status.BootTime = time.Now()
		log.Noticef("Update domainId %d bootTime %s for %s",
			status.DomainId, status.BootTime.Format(time.RFC3339Nano),
			status.Key())
	}

	status.Activated = true
	status.KubeTrustLoggedState = 0
	// create a new json file in the filesystem for the specific VM.
	activeapp.CreateLocalAppActiveFile(log, status.UUIDandVersion.UUID.String())

	log.Functionf("doActivateTail(%v) done for %s",
		status.UUIDandVersion, status.DisplayName)
}

// shutdown and wait for the domain to go away; if that fails destroy and wait
// shutdownBudget decides how a domain in the given virtualization mode is asked
// to stop: whether a poweroff request is sent at all, and how long that request
// is given to take effect before the caller escalates to a forced stop.
// maxDelay is the budget for a mode that warrants waiting the whole way.
func shutdownBudget(mode types.VmMode,
	maxDelay time.Duration) (doShutdown bool, firstDelay time.Duration) {

	switch mode {
	case types.HVM, types.FML, types.PV:
		// Do a short shutdown wait, just in case there are
		// PV tools in guest, then a shutdown -F. PV is the zero value of
		// VmMode and so also covers a config that leaves the mode unset. No
		// remaining hypervisor treats it as a paravirtualised guest, so it is
		// no more likely to service the poweroff request than an HVM one and
		// gets the same short wait rather than the whole budget.
		return true, hypervisor.GracefulShutdownWait
	}
	return false, maxDelay
}

func doInactivate(ctx *domainContext, status *types.DomainStatus, impatient bool) {

	log.Functionf("doInactivate(%v) for %s domainId %d",
		status.UUIDandVersion, status.DisplayName, status.DomainId)

	// Defense-in-depth: in kubevirt cluster mode, never tear down the
	// cluster-shared VMIRS while the user still wants the app up
	// (UserActivate=true) AND no real lifecycle event has occurred
	// (PurgeCounter and RestartCounter both match status). The legitimate
	// teardown paths — handleDelete (impatient=true), a real user opt-out
	// (UserActivate=false), a purge (PurgeCounter change → kubeName
	// change), and a controller Restart (RestartCounter change) — bypass
	// this guard.
	if ctx.hvTypeKube && !impatient {
		if cfg := lookupDomainConfig(ctx, status.Key()); cfg != nil &&
			cfg.UserActivate &&
			cfg.PurgeCounter == status.PurgeCounter &&
			cfg.RestartCounter == status.RestartCounter {
			log.Noticef("doInactivate(%s) kubevirt: skipping Delete/Cleanup "+
				"(UserActivate=true, Purge/Restart counters unchanged); leaving VMIRS to cluster",
				status.Key())
			return
		}
	}

	domainID, _, err := hyper.Task(status).Info(status.DomainName)
	if err == nil && domainID != status.DomainId {
		status.DomainId = domainID
		status.BootTime = time.Now()
		log.Noticef("Update domainId %d bootTime %s for %s",
			status.DomainId, status.BootTime.Format(time.RFC3339Nano),
			status.Key())
	} else if err != nil {
		log.Errorf("doInactivate(%v) for %s Info error: %s",
			status.UUIDandVersion, status.DisplayName, err)
	}
	maxDelay := time.Second * 600 // 10 minutes
	if impatient {
		maxDelay /= 10
	}

	doShutdown, firstDelay := shutdownBudget(status.VirtualizationMode, maxDelay)

	// A kubevirt deactivate hands the teardown to Kubernetes and returns:
	// deleting the VMIRS is the whole of EVE's part, and reaping the VMI and
	// its pod can outlast any budget worth blocking a config apply for.
	// verifyStatus settles the state once Info reports all three absent.
	// handleDelete (impatient) stays synchronous, because it unpublishes
	// DomainStatus as soon as this returns.
	if asyncKubevirtDeactivate(ctx, status, impatient) {
		status.State = types.HALTING
		publishDomainStatus(ctx, status)
		if err := DomainShutdown(ctx, *status, false); err != nil {
			log.Errorf("doInactivate(%s) Shutdown failed: %s", status.Key(), err)
		}
		return
	}

	if status.DomainId != 0 {
		status.State = types.HALTING
		publishDomainStatus(ctx, status)

		if doShutdown {
			// If the Shutdown fails we don't wait; assume failure
			// was due to no PV tools
			if err := DomainShutdown(ctx, *status, false); err != nil {
				log.Errorf("DomainShutdown %s failed: %s",
					status.DomainName, err)
			} else {
				// Wait for the domain to go away
				log.Functionf("doInactivate(%v) for %s: waiting for domain to shutdown",
					status.UUIDandVersion, status.DisplayName)
				gone := waitForDomainGone(*status, firstDelay)
				if gone {
					status.DomainId = 0
				}
			}
		}
	}
	if status.DomainId != 0 && doShutdown {
		// This often fails with "X is an invalid domain identifier (rc=-6)"
		// due to the DomainShutdown above, in which case
		// the domain is already on the way down.
		// In case of errors we proceed directly to deleting the task,
		// and after that we waitForDomainGone
		if err := DomainShutdown(ctx, *status, true); err != nil {
			log.Warnf("DomainShutdown -F %s failed: %s",
				status.DomainName, err)
		} else {
			log.Functionf("doInactivate(%v) for %s Shutdown(force) succeeded",
				status.UUIDandVersion, status.DisplayName)
			// Wait for the domain to go away
			log.Functionf("doInactivate(%v) for %s: waiting for domain to poweroff",
				status.UUIDandVersion, status.DisplayName)
			gone := waitForDomainGone(*status, maxDelay)
			if gone {
				status.DomainId = 0
			}
		}
	}

	if status.DomainId != 0 {
		if err := hyper.Task(status).Delete(status.DomainName); err != nil {
			log.Errorf("Failed to delete domain %s (%v)", status.DomainName, err)
		} else {
			log.Functionf("doInactivate(%v) for %s: Delete succeeded",
				status.UUIDandVersion, status.DisplayName)
		}
		// Even if Delete failed we wait
		log.Functionf("doInactivate(%v) for %s: waiting for domain to be destroyed",
			status.UUIDandVersion, status.DisplayName)
		gone := waitForDomainGone(*status, maxDelay)
		if gone {
			status.DomainId = 0
		}
	}

	// Terminate the vTPM instance if it was running, so we don't leave
	// orphaned swtpm processes (e.g. when transitioning to DisableVTPM=true).
	if status.VirtualTPM {
		wp := &types.WatchdogParam{Ps: ctx.ps, AgentName: agentName, WarnTime: warningTime, ErrTime: errorTime}
		if err := hyper.Task(status).VirtualTPMTerminate(status.DomainName, wp); err != nil {
			log.Errorf("Failed to terminate vTPM for %s: %s", status.DomainName, err)
		}
	}

	doCleanup(ctx, status)
}

func doCleanup(ctx *domainContext, status *types.DomainStatus) {
	if err := hyper.Task(status).Cleanup(status.DomainName); err != nil {
		log.Errorf("failed to cleanup domain: %s (%v)", status.DomainName, err)
	}

	// If everything failed we leave it marked as Activated
	if status.DomainId != 0 {
		errStr := fmt.Sprintf("doInactivate(%s) failed to halt/destroy %d",
			status.Key(), status.DomainId)
		log.Error(errStr)
		// Don't clobber an existing error
		if !status.HasError() {
			status.SetErrorNow(errStr)
		}
	} else {
		status.Activated = false
		status.State = types.HALTED
	}
	// first try to unmount containers without force flag
	if !unmountContainers(ctx, status.DiskStatusList, false) {
		log.Warnln("unmountContainers not done, wait and retry with force flag")
		time.Sleep(10 * time.Second)
		// the second try to unmount containers with force flag
		if !unmountContainers(ctx, status.DiskStatusList, true) {
			log.Errorln("unmountContainers failed after retry with force flag")
		}
	}

	if ctx.cpuPinningSupported {
		ctx.cpuPlacement.release(ctx, status)
	}
	releaseAdapters(ctx, status.IoAdapterList, status.UUIDandVersion.UUID,
		status)
	status.IoAdapterList = nil
	status.BootFailed = false
	publishDomainStatus(ctx, status)

	// An app holding the boot VGA display forces the host console framebuffer
	// off (see updateVgaAccess). Now that the adapter is released, bring the
	// console back instead of waiting for the app config to be deleted.
	if vgaSwitch && ctx.vgaAccess {
		updateVgaAccess(ctx)
	}

	// Remove the boot file for the app instance unless the device is currently rebooting/shutting down.
	items := ctx.subNodeAgentStatus.GetAll()
	for _, st := range items {
		if agentStatus, ok := st.(types.NodeAgentStatus); ok {
			if !agentStatus.DeviceReboot && !agentStatus.DevicePoweroff && !agentStatus.DeviceShutdown {
				activeapp.DelLocalAppActiveFile(log, status.UUIDandVersion.UUID.String())
			}
		}
	}

	log.Functionf("doCleanup(%v) done for %s",
		status.UUIDandVersion, status.DisplayName)
}

// unmountContainers process provided diskStatusList and unmount all disks with Format_CONTAINER
func unmountContainers(ctx *domainContext, diskStatusList []types.DiskStatus, force bool) bool {
	done := true
	for _, ds := range diskStatusList {
		switch ds.Format {
		case zconfig.Format_CONTAINER:
			if err := ctx.casClient.UnmountContainerRootDir(ds.FileLocation, force); err != nil {
				log.Errorf("unmountContainers: %s", err)
				done = false
			}
		}
	}
	return done
}

// releaseAdapters is called when the domain is done with the device and we
// clear UsedByUUID
// In addition, if KeepInHost is set, we move it back to the host.
// If status is set, any errors are recorded in status
func releaseAdapters(ctx *domainContext, ioAdapterList []types.IoAdapter,
	myUUID uuid.UUID, status *types.DomainStatus) {

	log.Functionf("releaseAdapters(%s)", myUUID)
	ignoreErrors := (status == nil)
	var assignments []string
	var toWorker []*types.IoBundle
	for _, adapter := range ioAdapterList {
		log.Tracef("releaseAdapters processing adapter %d %s",
			adapter.Type, adapter.Name)
		aa := ctx.assignableAdapters
		list := aa.LookupIoBundleAny(adapter.Name)
		if len(list) == 0 {
			// The controller removed the IoBundle from the model while this
			// domain still held it (handleIBDelete already returned a PCI
			// device from pciback). Nothing is left to release.
			log.Errorf("releaseAdapters IoBundle disappeared %d %s for %s",
				adapter.Type, adapter.Name, myUUID)
			continue
		}
		for _, ib := range list {
			if ib == nil {
				continue
			}
			if status != nil && status.VirtualizationMode == types.NOHYPER && ib.Type == types.IoNetEth {
				// For NOHYPE containers, the adapter was released from
				// pciback at domain activation time and the interface was
				// moved into the container netns.  It returns to the root
				// netns automatically when the container exits.
				// Re-assign to pciback so it is ready for the next user
				// (could be a VM or another container).
				if ib.PciLong != "" && !ib.IsPCIBack {
					log.Noticef("releaseAdapters: returning %s (%s) to pciback after NOHYPE use",
						ib.Phylabel, ib.PciLong)
					// Use PCIReserveGeneric directly (same reason as the
					// PCIReleaseGeneric call in doAssignIoAdaptersToDomain:
					// the containerd hypervisor's PCIReserve is a no-op).
					if err := hypervisor.PCIReserveGeneric(ib.PciLong); err != nil {
						log.Errorf("releaseAdapters: PCIReserve failed for %s: %v",
							ib.PciLong, err)
					} else {
						ib.IsPCIBack = true
					}
				}
				ib.UsedByUUID = nilUUID
				continue
			}
			if ib.UsedByUUID != myUUID {
				log.Warnf("releaseAdapters IoBundle not ours by %s: %d %s for %s",
					ib.UsedByUUID, adapter.Type, adapter.Name,
					myUUID)
				continue
			}
			if ib.PciLong != "" && ib.KeepInHost && ib.IsPCIBack {
				if sharedHostGroup(aa, ib) {
					// The move worker returns it, with its time limit
					// and the vendor hooks.
					toWorker = append(toWorker, ib)
				} else {
					log.Functionf("releaseAdapters removing %s (%s) from %s",
						ib.Phylabel, ib.PciLong, myUUID)
					assignments = addNoDuplicate(assignments, ib.PciLong)
					ib.IsPCIBack = false
				}
			}
			ib.UsedByUUID = nilUUID
		}
		checkIoBundleAll(ctx)
	}
	for _, ib := range toWorker {
		updatePortAndPciBackIoBundle(ctx, ib)
	}
	for _, long := range assignments {
		err := hyper.PCIRelease(long)
		if err != nil && !ignoreErrors {
			status.SetErrorNow(err.Error())
		}
	}
	ctx.publishAssignableAdapters()
}

// Produce DomainStatus based on the config
func configToStatus(ctx *domainContext, config types.DomainConfig,
	status *types.DomainStatus) error {

	log.Functionf("configToStatus(%v) for %s",
		config.UUIDandVersion, config.DisplayName)
	status.DiskStatusList = make([]types.DiskStatus,
		len(config.DiskConfigList))
	need9P := false
	for i, dc := range config.DiskConfigList {
		ds := &status.DiskStatusList[i]
		ds.VolumeKey = dc.VolumeKey
		ds.ReadOnly = dc.ReadOnly
		ds.FileLocation = dc.FileLocation
		ds.Format = dc.Format
		ds.MountDir = dc.MountDir
		ds.DisplayName = dc.DisplayName
		ds.WWN = dc.WWN
		ds.CustomMeta = dc.CustomMeta
		// Generate Devtype for hypervisor package
		// XXX can hypervisor look at something different?
		if dc.Target == zconfig.Target_AppCustom {
			ds.Devtype = "AppCustom"
		} else if dc.Format == zconfig.Format_CONTAINER {
			if i == 0 {
				ds.MountDir = "/"
				status.OCIConfigDir = ds.FileLocation
			}
			ds.Devtype = ""
			need9P = true
		} else {
			ds.Devtype = "hdd"
			if dc.Format == zconfig.Format_ISO {
				// set required devtype and adjust format to raw as required by hypervisor
				ds.Format = zconfig.Format_RAW
				ds.Devtype = "cdrom"
			}
			if config.VirtualizationMode == types.LEGACY {
				ds.Devtype = "legacy"
			}
		}
		// map from i=1 to xvdb, 2 to xvdc etc
		ds.Vdev = fmt.Sprintf("xvd%c", int('a')+i)
	}

	//clean environment variables
	status.EnvVariables = nil
	status.ExpandEnvVariables = false

	// Fetch cloud-init userdata
	if config.IsCipher || config.CloudInitUserData != nil {
		ciStr, err := fetchCloudInit(ctx, config)
		if err != nil {
			return fmt.Errorf("failed to fetch cloud-init userdata: %s",
				err)
		}

		// Set FML custom resolution if it is set in cloud-init config,
		// xxx : this is hack and this should be removed, this should be
		// part of the vm config, but desprate times call for desprate measures.
		if cloudconfig.IsCloudConfig(ciStr) {
			setFmlCustomResolution(ciStr, status)
		}

		if status.OCIConfigDir != "" { // If AppInstance is a container, we need to parse cloud-init config and apply the supported parts
			if cloudconfig.IsCloudConfig(ciStr) { // treat like the cloud-init config
				cc, err := cloudconfig.ParseCloudConfig(ciStr)
				if err != nil {
					return fmt.Errorf("failed to unmarshal cloud-init userdata: %s",
						err)
				}
				status.WritableFiles = cc.WriteFiles

				envList, err := parseEnvVariablesFromCloudInit(cc.RunCmd)
				if err != nil {
					return fmt.Errorf("failed to parse environment variable from cloud-init userdata: %s",
						err)
				}
				status.EnvVariables = envList
				// an entry of runcmd is a line of shell
				status.ExpandEnvVariables = true
			} else { // treat like the key value map for envs (old syntax)
				envPairs := strings.Split(ciStr, "\n")
				envList, err := parseEnvVariablesFromCloudInit(envPairs)
				if err != nil {
					return fmt.Errorf("failed to parse environment variable from cloud-init env map: %s",
						err)
				}
				status.EnvVariables = envList
			}
			// On HV=k a container with VirtualizationMode != NOHYPER is launched
			// as a shim VMI via eve-external-boot-image. The container rootfs is
			// a PVC built at volume-creation time, so the snapshot-mount path
			// that normally writes /environment and /mountPoints is skipped
			// (see Format_CONTAINER in doActivate). Deliver both via the
			// kubevirt-native CloudInitNoCloud volume — kubevirt synthesizes the
			// cidata ISO inside the launcher pod, which the eve-external-boot-
			// image initrd then probes via `blkid -L cidata`.
			//
			// The payload carries two kinds of lines:
			//   #EVE_VOLMOUNT=<path>     — one per virtio user volume, in the
			//                              same order kubevirt enumerates them
			//                              as /dev/vd[b,c,...]; rewritten by
			//                              the initrd into /mnt/mountPoints so
			//                              mount_disk.sh can map device → dir.
			//   KEY='value'              — env vars, sourced as `export KEY=...`
			//                              into /mnt/environment; KEY="value"
			//                              where the shell has to expand it.
			// The initrd handles each line kind separately. Volume markers use
			// a shell comment prefix so they're inert under `. /mnt/environment`.
			// VM apps and HV=kvm container shims continue to use the standard
			// HostDisk-backed ISO path via appendCloudInitDisk below.
			if ctx.hvTypeKube && config.VirtualizationMode != types.NOHYPER {
				mountUserData := mountDirsToUserData(status.DiskStatusList)
				envUserData := envVarsToUserData(status.EnvVariables, status.ExpandEnvVariables)
				userData := mountUserData + envUserData
				if userData != "" {
					status.DiskStatusList = append(status.DiskStatusList, types.DiskStatus{
						Devtype:    "cloudinit-nocloud",
						CustomMeta: userData,
						ReadOnly:   true,
					})
				}
			}
		} else { // If AppInstance is a VM, attach the cloud-init disk
			if err := appendCloudInitDisk(ctx, config, ciStr, status); err != nil {
				return err
			}
		}
	}

	if need9P {
		status.DiskStatusList = append(status.DiskStatusList, types.DiskStatus{
			FileLocation: "/mnt",
			Devtype:      "9P",
			ReadOnly:     false,
		})
	}
	return nil
}

func setFmlCustomResolution(config string, status *types.DomainStatus) {
	var cloudinit map[string]interface{}
	err := yaml.Unmarshal([]byte(config), &cloudinit)
	if err != nil {
		log.Errorf("error parsing cloud-config YAML: %v", err)
		return
	}

	if val, ok := cloudinit[string(types.FmlCustomResolution)]; ok {
		if fmlCustomResolution, valid := val.(string); valid {
			status.FmlCustomResolution = fmlCustomResolution
			log.Noticef("FML resolution is set to: %s", status.FmlCustomResolution)
		}
	}
}

// Check for errors and reserve any assigned adapters.
// Please note that reservation is done only by setting UsedByUUID to the application UUID.
// The actual call to PCIReserve() is done later by doAssignIoAdaptersToDomain().
// checkAdapters reports why config's IO adapters cannot be reserved for it, or
// nil when they can. It changes nothing.
func checkAdapters(ctx *domainContext, config types.DomainConfig) *types.ErrorDescription {
	description := types.ErrorDescription{}

	hasIOVirtualization := true
	capabilities, err := lookupCapabilities(ctx)
	if err != nil {
		log.Errorf("cannot check capabilities: %v", err)
	} else {
		hasIOVirtualization = capabilities.IOVirtualization
	}

	for _, adapter := range config.IoAdapterList {
		log.Functionf("checkAdapters processing adapter %d %s",
			adapter.Type, adapter.Name)
		// Lookup to make sure adapter exists on this device
		list := ctx.assignableAdapters.LookupIoBundleAny(adapter.Name)
		if len(list) == 0 {
			description.Error = fmt.Sprintf("unknown adapter %d %s",
				adapter.Type, adapter.Name)
			return &description
		}

		for _, ibp := range list {
			if ibp == nil {
				continue
			}
			log.Functionf("checkAdapters processing adapter %d %s phylabel %s",
				adapter.Type, adapter.Name, ibp.Phylabel)
			if config.VirtualizationMode == types.NOHYPER && ibp.Type == types.IoNetEth {
				// For NOHYPE containers we do not need IO virtualization
				// for ethernet adapters — we move the kernel interface
				// into the container's network namespace instead.
				// Still reserved (UsedByUUID), but skip PCI checks.
				log.Noticef("checkAdapters: NOHYPE ethernet io, skip PCI/IOV check for %s",
					ibp.Phylabel)
				continue
			}
			if ibp.AssignmentGroup == "" {
				description.Error = fmt.Sprintf("adapter %d %s phylabel %s is not assignable",
					adapter.Type, adapter.Name, ibp.Phylabel)
				return &description
			}
			if ibp.UsedByUUID != config.UUIDandVersion.UUID &&
				ibp.UsedByUUID != nilUUID {
				// Check if current user of ibp is halting
				extraStr := ""
				other := lookupDomainStatusByUUID(ctx, ibp.UsedByUUID)
				if other == nil {
					log.Warnf("UsedByUUID %s but no status",
						ibp.UsedByUUID)
					extraStr = "(which is missing)"
				} else {
					description.ErrorSeverity = types.ErrorSeverityWarning
					if other.State == types.HALTING {
						extraStr = "(which is halting)"
						description.ErrorSeverity = types.ErrorSeverityNotice
					}
					description.ErrorEntities = []*types.ErrorEntity{{EntityID: other.UUIDandVersion.UUID.String(), EntityType: types.ErrorEntityAppInstance}}
					description.ErrorRetryCondition = "Will wait for adapter to release from app"
				}
				description.Error = fmt.Sprintf("adapter %d %s used by %s %s",
					adapter.Type, adapter.Name,
					ibp.UsedByUUID, extraStr)
				return &description
			}
			if ibp.IsPort {
				description.Error = fmt.Sprintf("adapter %d %s phylabel %s is (part of) a zedrouter port",
					adapter.Type, adapter.Name, ibp.Phylabel)
				return &description
			}
			if types.IsSharedHostDevice(ibp) {
				description.Error = fmt.Sprintf("adapter %d %s phylabel %s is shared with the host (usage Shared); only a Dedicated GPU can be assigned to an application",
					adapter.Type, adapter.Name, ibp.Phylabel)
				return &description
			}
			if types.IsHostSharable(ibp) && !ibp.KeepInHost && !ibp.IsPCIBack &&
				ibp.UsedByUUID == nilUUID {
				description.Error = fmt.Sprintf("adapter %d %s phylabel %s is still leaving the host driver",
					adapter.Type, adapter.Name, ibp.Phylabel)
				description.ErrorSeverity = types.ErrorSeverityWarning
				description.ErrorRetryCondition = "Will wait for the GPU to be moved to passthrough"
				return &description
			}
			if errStr := ibp.Error.HardErrorString(); errStr != "" {
				description.Error = fmt.Sprintf("adapter %d %s phylabel %s has error: %s",
					adapter.Type, adapter.Name, ibp.Phylabel, errStr)
				return &description
			}
		}
		for _, ibp := range list {
			if ibp != nil && ibp.PciLong != "" && !hasIOVirtualization {
				description.Error = fmt.Sprintf("no I/O virtualization support: adapter %d %s phylabel %s cannot be assigned",
					adapter.Type, adapter.Name, ibp.Phylabel)
				return &description
			}
		}
	}
	return nil
}

// reserveAdapters marks config's IO adapters as used by it, when checkAdapters
// finds them free.
func reserveAdapters(ctx *domainContext, config types.DomainConfig) *types.ErrorDescription {
	log.Functionf("reserveAdapters(%v) for %s",
		config.UUIDandVersion, config.DisplayName)

	if description := checkAdapters(ctx, config); description != nil {
		return description
	}
	for _, adapter := range config.IoAdapterList {
		for _, ibp := range ctx.assignableAdapters.LookupIoBundleAny(adapter.Name) {
			if ibp == nil {
				continue
			}
			log.Tracef("reserveAdapters setting uuid %s for adapter %d %s phylabel %s",
				config.Key(), adapter.Type, adapter.Name, ibp.Phylabel)
			ibp.UsedByUUID = config.UUIDandVersion.UUID
		}
	}
	ctx.publishAssignableAdapters()
	return nil
}

func addNoDuplicate(list []string, add string) []string {

	for _, s := range list {
		if s == add {
			return list
		}
	}
	return append(list, add)
}

// Need to compare what might have changed. If any content change
// then we need to reboot. Thus version can change but can't handle disk or
// vif changes.
// XXX should we reboot if there are such changes? Or reject with error?
func handleModify(ctx *domainContext, key string,
	config *types.DomainConfig, status *types.DomainStatus) {

	log.Functionf("handleModify(%v) activate %t for %s state %s",
		config.UUIDandVersion, config.Activate, config.DisplayName,
		status.State.String())

	status.PendingModify = true
	publishDomainStatus(ctx, status)

	changed := false
	// if a VM has an error status, it should be restarted in the maybeRetryBoot function, not here
	if config.Activate && !status.Activated && status.State != types.BROKEN && !status.HasError() {
		log.Functionf("handleModify(%v) activating for %s",
			config.UUIDandVersion, config.DisplayName)

		if status.DomainName != config.GetTaskName() {
			status.DomainName = config.GetTaskName()
			status.AppNum = config.AppNum
			status.PurgeCounter = config.PurgeCounter
			status.RestartCounter = config.RestartCounter
			log.Functionf("handleModify(%v) set domainName %s for %s",
				config.UUIDandVersion, status.DomainName,
				config.DisplayName)
		} else if !ctx.hvTypeKube {
			// A restart that kept the task name (a local one, or a controller
			// that does not bump the version) comes back up here: record its
			// counters, or every later stop would look like a restart.
			status.PurgeCounter = config.PurgeCounter
			status.RestartCounter = config.RestartCounter
		}
		status.VifList = fillVifUsed(config.VifList)
		publishDomainStatus(ctx, status)

		// Update disks based on any change to volumes
		if err := configToStatus(ctx, *config, status); err != nil {
			log.Errorf("Failed to update DomainStatus from %v: %s",
				config, err)
			// will retry in maybeRetryConfig
			status.ConfigFailed = true
			status.PendingModify = false
			status.SetErrorNow(err.Error())
			publishDomainStatus(ctx, status)
			return
		}
		updateStatusFromConfig(status, *config)
		doActivate(ctx, *config, status)
		changed = true
	} else if !config.Activate {
		log.Functionf("handleModify(%v) NOT activating for %s",
			config.UUIDandVersion, config.DisplayName)
		// A stopped workload neither waits for CPUs nor stays refused them:
		// the refusal goes with its error, which is cleared below.
		if !status.Placement.Assigned.Holds() && (status.Placement.Wait.Waiting() ||
			status.Placement.Verdict != types.CPUPlacementUnspecified) {
			status.Placement.Wait = types.CPUWait{}
			status.Placement.Verdict = types.CPUPlacementUnspecified
			publishDomainStatus(ctx, status)
		}
		// In kubevirt mode, an Activate=false that still carries UserActivate=true
		// is normally a cluster-status cascade (failover bookkeeping, transient
		// scheduling churn) where the VMIRS identity is unchanged — preserve it
		// for cluster recovery. But on a purge the kubeName changes
		// (PurgeCounter increments), and on a controller Restart the
		// RestartCounter increments; in either case the OLD VMIRS must be
		// torn down before the NEW one is created. Discriminate via
		// PurgeCounter and RestartCounter.
		purgeChanged := config.PurgeCounter != status.PurgeCounter
		restartChanged := config.RestartCounter != status.RestartCounter
		teardownNeeded := purgeChanged || restartChanged
		if !teardownNeeded {
			// A plain stop, unlike a restart, ends a repack's claim on the
			// workload.
			ctx.cpuPlacement.forget(ctx, status.UUIDandVersion.UUID)
		}
		if ctx.hvTypeKube && config.UserActivate && !teardownNeeded {
			if status.HasError() {
				log.Noticef("handleModify(%s) kubevirt: clearing error without "+
					"Delete (UserActivate=true, Purge/Restart counters unchanged): %s",
					status.Key(), status.Error)
				status.ClearError()
				publishDomainStatus(ctx, status)
				changed = true
			} else if status.Activated {
				log.Noticef("handleModify(%s) kubevirt: skipping doInactivate "+
					"(UserActivate=true, Purge/Restart counters unchanged); leaving VMIRS to cluster",
					status.Key())
			}
		} else if status.HasError() {
			log.Noticef("handleModify(%s) clearing existing error: %s",
				status.Key(), status.Error)
			status.ClearError()
			publishDomainStatus(ctx, status)
			doInactivate(ctx, status, false)
			updateStatusFromConfig(status, *config)
			changed = true
		} else if status.Activated {
			// Purge or Restart change in kubevirt mode: tear down the OLD
			// VMIRS now (impatient=true bypasses the kubevirt cluster-trust
			// guard in doInactivate).
			impatient := ctx.hvTypeKube && teardownNeeded
			if impatient {
				log.Noticef("handleModify(%s) kubevirt: Purge %d->%d Restart %d->%d; "+
					"tearing down old VMIRS",
					status.Key(),
					status.PurgeCounter, config.PurgeCounter,
					status.RestartCounter, config.RestartCounter)
			}
			doInactivate(ctx, status, impatient)
			updateStatusFromConfig(status, *config)
			// Advance both counters only after the old VMIRS was successfully
			// torn down (status.Activated cleared by doInactivate's tail).
			// Otherwise a retry tick must still see teardownNeeded=true so it
			// retries the teardown rather than misclassifying the orphan as
			// a transient cluster cascade.
			if impatient && !status.Activated {
				status.PurgeCounter = config.PurgeCounter
				status.RestartCounter = config.RestartCounter
			}
			changed = true
		}
		// Update disks based on any change to volumes
		if err := configToStatus(ctx, *config, status); err != nil {
			log.Errorf("Failed to update DomainStatus from %v: %s",
				config, err)
			// will retry in maybeRetryConfig
			status.ConfigFailed = true
			status.PendingModify = false
			status.SetErrorNow(err.Error())
			publishDomainStatus(ctx, status)
			return
		}
		updateStatusFromConfig(status, *config)
		changed = true
	}
	if changed {
		// XXX could we also have changes in the IoBundle?
		// Need to update the UsedByUUID if so since we reserved
		// the IoBundle in handleCreate before activating.
		// XXX currently those reservations are only changed
		// in handleDelete
		status.PendingModify = false
		publishDomainStatus(ctx, status)
		log.Functionf("handleModify(%v) DONE for %s",
			config.UUIDandVersion, config.DisplayName)
		return
	}

	// XXX check if we have status.HasError() and delete and retry
	// even if same version. XXX won't the above Activate/Activated checks
	// result in redoing things? Could have failures during copy i.e.
	// before activation.

	if config.UUIDandVersion.Version == status.UUIDandVersion.Version {
		log.Functionf("Same version %s for %s",
			config.UUIDandVersion.Version, key)
		status.PendingModify = false
		publishDomainStatus(ctx, status)
		return
	}

	publishDomainStatus(ctx, status)
	// XXX Any work?
	// XXX create tmp domain cfg and diff against existing one
	// If different then stop and start. XXX domain shutdown takes a while
	// need to watch status using a go routine?

	status.PendingModify = false
	status.UUIDandVersion = config.UUIDandVersion
	publishDomainStatus(ctx, status)
	log.Functionf("handleModify(%v) DONE for %s",
		config.UUIDandVersion, config.DisplayName)
}

func updateStatusFromConfig(status *types.DomainStatus, config types.DomainConfig) {
	status.VirtualizationMode = config.VirtualizationModeOrDefault()
	status.EnableVnc = config.EnableVnc
	status.EnableVncShimVM = config.EnableVncShimVM
	status.VncDisplay = config.VncDisplay
	status.VncPasswd = config.VncPasswd
	status.DisableLogs = config.DisableLogs
}

// fillVifUsed iterates over vifs from received config and fill VifUsed
func fillVifUsed(vifList []types.VifConfig) []types.VifInfo {
	var retList []types.VifInfo
	for _, net := range vifList {
		retList = append(retList, types.VifInfo{VifConfig: net})
	}
	return checkIfEmu(retList)
}

// If we have a -emu named interface we assume it is being used
func checkIfEmu(vifList []types.VifInfo) []types.VifInfo {
	var retList []types.VifInfo

	for _, net := range vifList {
		net.VifUsed = net.Vif
		emuIfname := net.Vif + "-emu"
		_, err := netlink.LinkByName(emuIfname)
		if err == nil && net.VifUsed != emuIfname {
			log.Functionf("Found EMU %s and update %s", emuIfname, net.VifUsed)
			net.VifUsed = emuIfname
		}
		retList = append(retList, net)
	}
	return retList
}

// Used to wait both after shutdown and destroy
func waitForDomainGone(status types.DomainStatus, maxDelay time.Duration) bool {
	delay := time.Second
	var waited time.Duration
	for {
		log.Functionf("waitForDomainGone(%v) for %s: waiting for %v",
			status.UUIDandVersion, status.DisplayName, delay)
		if delay != 0 {
			time.Sleep(delay)
			waited += delay
		}
		_, state, err := hyper.Task(&status).Info(status.DomainName)
		if err != nil {
			log.Errorf("waitForDomainGone(%v) for %s error %s state %s",
				status.UUIDandVersion, status.DisplayName,
				err, state.String())
			// If we get here it is typically because Info reported
			// the task as broken.
			return true
		}
		if state == types.HALTED || state == types.UNKNOWN {
			log.Functionf("waitForDomainGone(%v) for %s: done state %s",
				status.UUIDandVersion, status.DisplayName,
				state.String())
			return true
		}
		// Under kubevirt HALTING means the reverse of the case below: the
		// VMIRS is gone and Kubernetes is still reaping the VMI and its
		// pod. Nothing is parked for the caller to reap, so keep polling
		// until the workload is really absent.
		if state == types.HALTING && !base.IsHVTypeKube() {
			// The guest has powered off but the hypervisor process is still
			// paused holding its resources (e.g. qemu -no-shutdown). Stop
			// waiting and let the caller reap it (Delete) now rather than
			// polling out the graceful-shutdown budget. Not "gone" yet: the
			// process still has to be quit and its resources released.
			log.Noticef("waitForDomainGone(%v) for %s: guest powered off (state %s); reaping now",
				status.UUIDandVersion, status.DisplayName, state.String())
			return false
		}
		log.Functionf("waitForDomainGone(%v) for %s state still %s waited %v",
			status.UUIDandVersion, status.DisplayName,
			state.String(), waited)
		if waited > maxDelay {
			// Give up
			log.Warnf("waitForDomainGone(%v) for %s: giving up after %v state %s",
				status.UUIDandVersion, status.DisplayName,
				waited, state.String())
			return false
		}
		delay = 2 * delay
		if delay > time.Minute {
			delay = time.Minute
		}
	}
}

func handleDelete(ctx *domainContext, key string, status *types.DomainStatus) {

	log.Functionf("handleDelete(%v) for %s",
		status.UUIDandVersion, status.DisplayName)

	status.PendingDelete = true
	publishDomainStatus(ctx, status)

	// In kubevirt mode, always route through doInactivate(impatient=true)
	// even when Activated=false. The cluster-trust path may have left the
	// VMIRS in the cluster while DomainStatus reads Activated=false (e.g.
	// State=BOOTING after a Start that did not reach RUNNING). doCleanup
	// alone calls hyper.Cleanup → waitForVMI(available=false) which blocks
	// up to 15 minutes waiting for a VMIRS that nothing has deleted.
	// doInactivate(impatient=true) calls Stop first (StopReplicaVMI) then
	// Cleanup, actually deleting the VMIRS.
	if status.Activated || ctx.hvTypeKube {
		doInactivate(ctx, status, true)
	} else if status.HasError() {
		doCleanup(ctx, status)
	}

	// Check if the USB controller became available for dom0
	updateUsbAccess(ctx)
	updateVgaAccess(ctx)

	// Delete the domain cfg file for good measure
	filename := domCfgFilename(status.AppNum)
	if err := os.Remove(filename); err != nil {
		log.Errorln(err)
	}
	deleteCloudInitISO(ctx, *status)

	status.PendingDelete = false
	publishDomainStatus(ctx, status)
	// Write out what we modified to DomainStatus aka delete
	unpublishDomainStatus(ctx, status)
	// A workload that failed to boot still holds its CPUs here.
	ctx.cpuPlacement.release(ctx, status)
	ctx.cpuPlacement.forget(ctx, status.UUIDandVersion.UUID)
	// No point in publishing metrics any more
	ctx.pubDomainMetric.Unpublish(status.Key())

	err := hyper.Task(status).Delete(status.DomainName)
	if err != nil {
		log.Errorln(err)
	}

	wp := &types.WatchdogParam{Ps: ctx.ps, AgentName: agentName, WarnTime: warningTime, ErrTime: errorTime}
	if err := hyper.Task(status).VirtualTPMTeardown(status.DomainName, wp); err != nil {
		log.Errorln(err)
	}

	log.Functionf("handleDelete(%v) DONE for %s",
		status.UUIDandVersion, status.DisplayName)
}

// DomainCreate is a wrapper for domain creation
// returns domainID and error
func DomainCreate(ctx *domainContext, status types.DomainStatus) (int, error) {

	var (
		domainID int
		err      error
	)

	filename := domCfgFilename(status.AppNum)
	log.Functionf("DomainCreate %s ... domCfgFilename - %s", status.DomainName, filename)

	// Now create a domain
	log.Functionf("Creating domain with the config - %s", filename)
	config := lookupDomainConfig(ctx, status.Key())
	if config == nil {
		// Odd to have status but no config
		log.Errorf("DomainCreate(%s) no DomainConfig", status.Key())
		return 0, fmt.Errorf("DomainCreate(%s) no DomainConfig", status.Key())
	}
	domainID, err = hyper.Task(&status).Create(status.DomainName, filename, config)

	return domainID, err
}

// DomainShutdown is a wrapper for domain shutdown
func DomainShutdown(ctx *domainContext, status types.DomainStatus, force bool) error {

	var err error
	log.Functionf("DomainShutdown force-%v %s %d", force, status.DomainName, status.DomainId)

	// Stop the domain
	log.Functionf("Stopping domain - %s", status.DomainName)

	err = hyper.Task(&status).Stop(status.DomainName, force)

	return err
}

func handleDNSCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleDNSImpl(ctxArg, key, statusArg)
}

func handleDNSModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleDNSImpl(ctxArg, key, statusArg)
}

func handleDNSImpl(ctxArg interface{}, key string,
	statusArg interface{}) {

	status := statusArg.(types.DeviceNetworkStatus)
	ctx := ctxArg.(*domainContext)
	if key != "global" {
		log.Functionf("handleDNSImpl: ignoring %s", key)
		return
	}
	if status.DPCKey == "" {
		// Do not activate PhysicalIOAdapterList subscription until NIM receives
		// a DPC and publishes corresponding DNS.
		// NIM can publish DNS even before it receives first DPC. In such case
		// DPCKey is empty.
		// The goal is to avoid assigning network ports to PCIBack if they are going to be
		// used for management purposes. This way we avoid doing unintended port assignment
		// to PCIBack that would be shortly followed by a release, therefore mitigating
		// the risk of race conditions between domainmgr and NIM.
		log.Warnf("handleDNSImpl: DNS with empty DPCKey")
		return
	}
	// Ignore test status and timestamps
	// Compare Testing to save its updated value which is used by us
	if ctx.deviceNetworkStatus.MostlyEqual(status) &&
		ctx.deviceNetworkStatus.Testing == status.Testing {
		log.Functionf("handleDNSImpl unchanged")
		ctx.DNSinitialized = true
		return
	}
	log.Functionf("handleDNSImpl: changed %v",
		cmp.Diff(ctx.deviceNetworkStatus, status))
	// Even if Testing is set we look at it for pciback transitions to
	// bring things out of pciback (but not to add to pciback)
	ctx.deviceNetworkStatus = status
	updatePortAndPciBackIoBundleAll(ctx)
	ctx.DNSinitialized = true
	log.Functionf("handleDNSImpl done for %s", key)
}

func handleDNSDelete(ctxArg interface{}, key string, statusArg interface{}) {

	ctx := ctxArg.(*domainContext)
	if key != "global" {
		log.Functionf("handleDNSDelete: ignoring %s", key)
		return
	}
	log.Functionf("handleDNSDelete for %s", key)
	ctx.deviceNetworkStatus = types.DeviceNetworkStatus{}
	ctx.DNSinitialized = false
	updatePortAndPciBackIoBundleAll(ctx)
	log.Functionf("handleDNSDelete done for %s", key)
}

func handleGlobalConfigCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleGlobalConfigImpl(ctxArg, key, statusArg)
}

func handleGlobalConfigModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleGlobalConfigImpl(ctxArg, key, statusArg)
}

func handleGlobalConfigImpl(ctxArg interface{}, key string,
	statusArg interface{}) {

	ctx := ctxArg.(*domainContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigImpl: ignoring %s", key)
		return
	}
	log.Functionf("handleGlobalConfigImpl for %s", key)
	gcp := agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	if gcp != nil {
		if gcp.GlobalValueInt(types.DomainBootRetryTime) != 0 {
			ctx.domainBootRetryTime = gcp.GlobalValueInt(types.DomainBootRetryTime)
		}
		// XXX remove the initialized case?
		usbAccess := allowLocalAccess(gcp.GlobalValueBool(types.UsbAccess))
		if usbAccess != ctx.usbAccess || !ctx.setInitialUsbAccess {
			ctx.usbAccess = usbAccess
			updateUsbAccess(ctx)
			ctx.setInitialUsbAccess = true
		}
		vgaAccess := allowLocalAccess(gcp.GlobalValueBool(types.VgaAccess))
		if vgaAccess != ctx.vgaAccess || !ctx.setInitialVgaAccess {
			ctx.vgaAccess = vgaAccess
			updateVgaAccess(ctx)
			ctx.setInitialVgaAccess = true
		}
		consoleAccess := allowLocalAccess(gcp.GlobalValueBool(types.ConsoleAccess))
		if consoleAccess != ctx.consoleAccess || !ctx.setInitialConsoleAccess {
			ctx.consoleAccess = consoleAccess
			updateConsoleAccess(ctx)
			ctx.setInitialConsoleAccess = true
		}
		metricInterval := gcp.GlobalValueInt(types.MetricInterval)
		if metricInterval != 0 && ctx.metricInterval != metricInterval {
			// adjust publishTicker interval if metricInterval changed
			interval := time.Duration(metricInterval) * time.Second
			max := float64(interval) / publishTickerDivider
			min := max * 0.3
			ctx.publishTicker.UpdateRangeTicker(time.Duration(min), time.Duration(max))

			ctx.metricInterval = metricInterval
		}
		ctx.processCloudInitMultiPart = gcp.GlobalValueBool(types.ProcessCloudInitMultiPart)
		ctx.qemuProcessCore = gcp.GlobalValueBool(types.QemuProcessCore)
		ctx.qemuGuestCore = gcp.GlobalValueBool(types.QemuGuestCore)
		ctx.qemuPauseOnCrash = gcp.GlobalValueBool(types.QemuPauseOnCrash)
		ctx.qemuGdb = gcp.GlobalValueBool(types.QemuGdb)
		ctx.GCInitialized = true
	}
	log.Functionf("handleGlobalConfigImpl done for %s. "+
		"DomainBootRetryTime: %d, usbAccess: %t, metricInterval: %d",
		key, ctx.domainBootRetryTime, ctx.usbAccess,
		ctx.metricInterval)
}

func handleGlobalConfigDelete(ctxArg interface{}, key string,
	statusArg interface{}) {

	ctx := ctxArg.(*domainContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigDelete: ignoring %s", key)
		return
	}
	log.Functionf("handleGlobalConfigDelete for %s", key)
	agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	log.Functionf("handleGlobalConfigDelete done for %s", key)
}

// This gets called once the GlobalConfig subscription/directory has been
// completely processed. Thus will signal that we might have an empty
// ConfigValueMap on initial boot, if GCComplete is set but GCInitialized is
// not set.
func handleGlobalConfigSync(ctxArg interface{}, done bool) {

	ctx := ctxArg.(*domainContext)
	log.Functionf("handleGlobalConfigSync %t", done)
	if done {
		ctx.GCComplete = true
	}
}

// getCloudInitUserData : returns decrypted cloud-init user data
func getCloudInitUserData(ctx *domainContext,
	dc types.DomainConfig) (types.EncryptionBlock, error) {

	if dc.CipherBlockStatus.IsCipher {
		status, decBlock, err := cipher.GetCipherCredentials(&ctx.decryptCipherContext,
			dc.CipherBlockStatus)
		ctx.pubCipherBlockStatus.Publish(status.Key(), status)
		if err != nil {
			log.Errorf("%s, domain config cipherblock decryption unsuccessful, falling back to cleartext: %v",
				dc.Key(), err)
			if dc.CloudInitUserData == nil {
				ctx.cipherMetrics.RecordFailure(log, types.MissingFallback)
				return decBlock, fmt.Errorf("domain config cipherblock decryption unsuccessful (%s); "+
					"no fallback data", err)
			}
			decBlock.ProtectedUserData = *dc.CloudInitUserData
			// We assume IsCipher is only set when there was some
			// data. Hence this is a fallback if there is
			// some cleartext.
			if decBlock.ProtectedUserData != "" {
				ctx.cipherMetrics.RecordFailure(log, types.CleartextFallback)
			} else {
				ctx.cipherMetrics.RecordFailure(log, types.MissingFallback)
			}
			return decBlock, nil
		}
		log.Functionf("%s, domain config cipherblock decryption successful", dc.Key())
		return decBlock, nil
	}
	log.Functionf("%s, domain config cipherblock not present", dc.Key())
	decBlock := types.EncryptionBlock{}
	if dc.CloudInitUserData == nil {
		ctx.cipherMetrics.RecordFailure(log, types.NoCipher)
		return decBlock, nil
	}
	decBlock.ProtectedUserData = *dc.CloudInitUserData
	if decBlock.ProtectedUserData != "" {
		ctx.cipherMetrics.RecordFailure(log, types.NoCipher)
	} else {
		ctx.cipherMetrics.RecordFailure(log, types.NoData)
	}
	return decBlock, nil
}

// fetch the cloud init content
func fetchCloudInit(ctx *domainContext,
	config types.DomainConfig) (string, error) {
	decBlock, err := getCloudInitUserData(ctx, config)
	if err != nil {
		errStr := fmt.Sprintf("%s, cloud-init data get failed %s",
			config.DisplayName, err)
		return "", errors.New(errStr)
	}

	ud, err := base64.StdEncoding.DecodeString(decBlock.ProtectedUserData)
	if err != nil {
		errStr := fmt.Sprintf("%s, base64 decode failed %s",
			config.DisplayName, err)
		return "", errors.New(errStr)
	}
	return string(ud), err
}

// Parse the list of environment variables from the cloud init
// We are expecting the environment variables to be pass in particular format in cloud-int
// Example:
// Key1=Val1
// Key2=Val2 ...
func parseEnvVariablesFromCloudInit(envPairs []string) (map[string]string, error) {
	var envStr string
	for _, v := range envPairs {
		pair := strings.SplitN(v, "=", 2)
		if len(pair) != 2 {
			// We will check syntax errors later
			envStr += v + "\n"
			continue
		}
		// Trim off (i.e., remove leading and trailing) spaces and
		// double quotes, so we allow declarations like "VAR=VALUE"
		key := strings.Trim(pair[0], " \"")
		value := strings.Trim(pair[1], " \"")
		envStr += key + "=\"" + value + "\"\n"
	}

	// Use go-envparse to parse all environment variables and check for
	// syntax errors. Fail if any invalid declaration is found
	envList, err := envp.Parse(bytes.NewReader([]byte(envStr)))
	if err != nil {
		return nil, fmt.Errorf("Error processing environment variables: %s", err)
	}
	return envList, nil
}

func cloudInitISOFileLocation(ctx *domainContext, uuid uuid.UUID) string {
	return fmt.Sprintf("%s/%s.cidata",
		ciDirname, uuid.String())
}

func getCloudInitVersion(config types.DomainConfig) string {
	//
	// `CloudInitVersion` is a proper field for cloud-init config tracking,
	// but this field was introduced long after the cloud-init feature
	// implemented and in order to keep backwards compatibility with old
	// configuration we return `UUIDandVersion.Version` as it was before
	// if `CloudInitVersion` is zeroed (thus does not exist).
	//
	// Why we need a separate version field? According to the spec
	// `UUIDandVersion.Version` is increased for each change of the application
	// config so even an application restart from the controller side leads
	// to the version increase, which in its turn leads to the config-init tool
	// restart on the guest side and this behavior is catastrophic.
	//
	if config.CloudInitVersion > 0 {
		return fmt.Sprintf("%d", config.CloudInitVersion)
	}

	return config.UUIDandVersion.Version
}

// Create a isofs with user-data and meta-data and add it to DiskStatus
// We do this in domainmgr and keep it in /run (and not volumemgr and /persist)
// since it 1) potentially contains confidential info like passwords,
// 2) only needed if we run as a VM, and 3) the data might be changed
// by the controller when reactivating hence
// more short-lived than other volumes/virtual disks.
// appendCloudInitDisk builds a cloud-init ISO from userData and appends it to
// status.DiskStatusList as a cdrom-type disk. The hypervisor backends pick it
// up the same way: kvm emits it as an attached cdrom drive; kubevirt mounts
// it as a HostDisk-backed cdrom (the virt-launcher reads it from the host's
// /run via the privileged virt-handler bind-mount, same path the existing
// user-supplied cdrom HostDisk branch in kubevirt.go relies on).
//
// This is the standard path for VM apps (raw cloud-config userData) and for
// HV=kvm container shim VMs (which today never actually call this function —
// their env vars reach the rootfs via the OCI spec path in containerd/oci.go).
// HV=k container shim VMIs use a separate NoCloud-disk DiskStatus emitted by
// the caller (the rootfs PVC is read-only at activate time, so we cannot bake
// /environment into it; the eve-external-boot-image initrd reads the attached
// cidata disk instead — see configToStatus and pkg/pillar/initrd).
func appendCloudInitDisk(ctx *domainContext, config types.DomainConfig,
	userData string, status *types.DomainStatus) error {
	switch config.MetaDataType {
	case types.MetaDataDrive, types.MetaDataDriveMultipart:
	default:
		return nil
	}
	ds, err := createCloudInitISO(ctx, config, userData)
	if err != nil {
		return err
	}
	status.DiskStatusList = append(status.DiskStatusList, *ds)
	return nil
}

// mountDirsToUserData renders one `#EVE_VOLMOUNT=<path>` line per user-attached
// virtio volume in the order kubevirt enumerates them as /dev/vd[b,c,...]
// inside the shim VMI. Used to build the user-data payload for a container
// shim-VMI's cloud-init NoCloud disk; the eve-external-boot-image initrd
// rewrites /mnt/mountPoints from these markers before mount_disk.sh runs.
//
// Order matters: mount_disk.sh maps the Nth enumerated extra block device to
// the Nth mountPoints line, so the line order must match the slice order of
// disks attached to the VMI in hypervisor/kubevirt.go.
//
// DiskStatusList[0] is the container rootfs PVC (becomes /dev/vda, the boot
// device) and is excluded. cdrom-type disks become sata /dev/sr* and don't
// participate in the [sv]d.* enumeration, so they're skipped too. A virtio
// volume with no MountDir (user attached it as a raw block device) gets an
// empty line so positional mapping for subsequent volumes stays correct;
// mount_disk.sh skips empty lines.
//
// Callable from any point before the 9P and cloudinit-nocloud entries have
// been appended to DiskStatusList — i.e. before the same-named branch in
// configToStatus appends our cidata disk.
func mountDirsToUserData(diskStatusList []types.DiskStatus) string {
	if len(diskStatusList) < 2 {
		return ""
	}
	var sb strings.Builder
	found := false
	for i := 1; i < len(diskStatusList); i++ {
		ds := diskStatusList[i]
		if ds.Devtype == "cdrom" {
			continue
		}
		fmt.Fprintf(&sb, "#EVE_VOLMOUNT=%s\n", ds.MountDir)
		if ds.MountDir != "" {
			found = true
		}
	}
	if !found {
		return ""
	}
	return sb.String()
}

// envVarsToUserData renders an env-var map as shell KEY='value' lines, sorted
// by key for determinism. Used to build the user-data payload for a container
// shim-VMI's cloud-init NoCloud disk; the eve-external-boot-image initrd
// sources these as `export KEY=value` before launching the container. With
// expand the lines are KEY="value", where the initrd's shell expands the value.
func envVarsToUserData(envVars map[string]string, expand bool) string {
	if len(envVars) == 0 {
		return ""
	}
	keys := make([]string, 0, len(envVars))
	for k := range envVars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	// The initrd's shell sources the lines: quote the values the way the
	// environment file of an HV=kvm shim VM has the ones of the user-data.
	quote := containerd.ShellLiteral
	if expand {
		quote = containerd.ShellExpanded
	}
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s=%s\n", k, quote(envVars[k]))
	}
	return sb.String()
}

func createCloudInitISO(ctx *domainContext,
	config types.DomainConfig, ciStr string) (*types.DiskStatus, error) {

	fileName := cloudInitISOFileLocation(ctx, config.UUIDandVersion.UUID)

	dir, err := os.MkdirTemp("", "cloud-init")
	if err != nil {
		log.Fatalf("createCloudInitISO failed %s", err)
	}
	defer os.RemoveAll(dir)

	didMultipart := false
	// If we need to help the guest VM we look for MIME multi-part
	// and use it to lay out the file/directory structure for the ISO
	// image. Even if set, If the content is not multi-part we treat it
	// as normal and fill in a user-data file below.
	if config.MetaDataType == types.MetaDataDriveMultipart ||
		ctx.processCloudInitMultiPart {
		didMultipart, err = handleMimeMultipart(dir, ciStr, true)
		if err != nil {
			return nil, err
		}
	}
	if !didMultipart {
		metafile, err := os.Create(dir + "/meta-data")
		if err != nil {
			log.Fatalf("createCloudInitISO failed %s", err)
		}
		metafile.WriteString(fmt.Sprintf("instance-id: %s/%s\n",
			config.UUIDandVersion.UUID.String(),
			getCloudInitVersion(config)))
		// Provide local-hostname only in case there isn't any hostname
		// declared in the cloud config
		if !cloudconfig.DeclaresHostname(ciStr) {
			metafile.WriteString(fmt.Sprintf("local-hostname: %s\n",
				config.UUIDandVersion.UUID.String()))
		}
		metafile.Close()

		// Handle normal user-data
		userFileName := "/user-data"
		if strings.Contains(ciStr, "#junos-config") {
			userFileName = "/juniper.conf"
		}
		userfile, err := os.Create(dir + userFileName)
		if err != nil {
			log.Fatalf("createCloudInitISO failed %s", err)
		}
		userfile.WriteString(ciStr)
		userfile.Close()
	}

	if err := mkisofs(fileName, dir); err != nil {
		errStr := fmt.Sprintf("createCloudInitISO failed %s", err)
		return nil, errors.New(errStr)
	}

	ds := new(types.DiskStatus)
	ds.FileLocation = fileName
	ds.Format = zconfig.Format_RAW
	// XXX FIXME the issue with declaring cloud init ISO xvdz is that:
	//   1. we may have more than 26 drives (unlikely)
	//   2. xvdz is only available via PV route
	// Both of these don't seem to be a problem for modern Linux kernels
	// and we can leave it be while we're looking for a more generic solution
	ds.Vdev = "xvdz"
	ds.ReadOnly = true
	// Generate Devtype for hypervisor package
	// XXX can hypervisor look at something different?
	ds.Devtype = "cdrom"
	return ds, nil
}

// deleteCloudInitISO will check if a file exists and if so delete it
func deleteCloudInitISO(ctx *domainContext, status types.DomainStatus) {
	fileName := cloudInitISOFileLocation(ctx, status.UUIDandVersion.UUID)
	if _, err := os.Stat(fileName); err != nil {
		return
	}
	if err := os.RemoveAll(fileName); err != nil {
		log.Error(err)
	}
}

// mkisofs -output %s -volid cidata -joliet -rock %s, fileName, dir
func mkisofs(output string, dir string) error {
	log.Functionf("mkisofs(%s, %s)", output, dir)

	cmd := "mkisofs"
	args := []string{
		"-output",
		output,
		"-volid",
		"cidata",
		"-joliet",
		"-rock",
		dir,
	}
	log.Functionf("Calling command %s %v\n", cmd, args)
	stdoutStderr, err := base.Exec(log, cmd, args...).WithUnlimitedTimeout(15 * time.Minute).CombinedOutput()
	if err != nil {
		errStr := fmt.Sprintf("mkisofs failed: %s",
			string(stdoutStderr))
		log.Errorln(errStr)
		return errors.New(errStr)
	}
	log.Functionf("mkisofs done")
	return nil
}

func handlePhysicalIOAdapterListCreate(ctxArg interface{}, key string,
	configArg interface{}) {
	handlePhysicalIOAdapterListImpl(ctxArg, key, configArg)
}

func handlePhysicalIOAdapterListModify(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {
	handlePhysicalIOAdapterListImpl(ctxArg, key, configArg)
}

func handlePhysicalIOAdapterListImpl(ctxArg interface{}, key string,
	configArg interface{}) {

	ctx := ctxArg.(*domainContext)
	phyIOAdapterList := configArg.(types.PhysicalIOAdapterList)
	aa := ctx.assignableAdapters

	defer func() {
		ctx.publishAssignableAdapters()
		log.Functionf("handlePhysicalIOAdapterListImpl() done len %d",
			len(aa.IoBundleList))
	}()

	log.Functionf("handlePhysicalIOAdapterListImpl: current len %d, update %+v",
		len(aa.IoBundleList), phyIOAdapterList)

	// Is this the initial setup?
	if !aa.Initialized {
		// Setup list first because functions lookup in IoBundleList
		for _, phyAdapter := range phyIOAdapterList.AdapterList {
			ib := types.IoBundleFromPhyAdapter(log, phyAdapter)
			// Fill in PCIlong, macaddr, unique
			_, err := checkAndFillIoBundle(ib)
			var missing []string
			if err != nil {
				missing = []string{err.Error()}
			}
			ib.Error.SetSourceErrors(types.ErrIoBundleMissingDevice{}, false, false, missing)
			// We assume AddOrUpdateIoBundle will preserve any
			// existing IsPort/IsPCIBack/UsedByUUID
			aa.AddOrUpdateIoBundle(log, *ib)

			// Adding PF before VF to have correct boot order
			if ib.Type == types.IoNetEthPF && ib.Vfs.Count > 0 {
				err := setupVf(ib, aa, log)
				if err != nil {
					err = fmt.Errorf("setupVf: %w", err)
					log.Error(err)
					ib.Error.Append(err)
				}
			} else if ib.Type == types.IoVCAN {
				// Initialize (create and enable) Virtual CAN device
				err := setupVCAN(ib)
				if err != nil {
					err = fmt.Errorf("setupVCAN: %w", err)
					log.Error(err)
					ib.Error.Append(err)
				}
			} else if ib.Type == types.IoCAN {
				// Initialize physical CAN device
				err := setupCAN(ib)
				if err != nil {
					err = fmt.Errorf("setupCAN: %w", err)
					log.Error(err)
					ib.Error.Append(err)
				}
			}
		}
		log.Functionf("handlePhysicalIOAdapterListImpl: initialized to get len %d",
			len(aa.IoBundleList))

		aa.CheckBadUSBBundles()
		// check for mismatched PCI-ids and assignment groups and mark as errors
		aa.CheckBadAssignmentGroups(log, hyper.PCISameController)
		for i := range aa.IoBundleList {
			ib := &aa.IoBundleList[i]
			log.Functionf("handlePhysicalIOAdapterListImpl: new Adapter: %+v",
				ib)
			updatePortAndPciBackIoBundle(ctx, ib)
		}
		aa.Initialized = true
		return
	}

	// Check if any adapters got deleted
	// Loop first then delete to avoid deleting while we iterate
	var deleteList []string
	for index := range aa.IoBundleList {
		phylabel := aa.IoBundleList[index].Phylabel
		phyAdapter := phyIOAdapterList.LookupAdapter(phylabel)
		if phyAdapter == nil {
			deleteList = append(deleteList, phylabel)
		}
	}
	for _, phylabel := range deleteList {
		handleIBDelete(ctx, phylabel)
	}

	// Any add or modify?
	for _, phyAdapter := range phyIOAdapterList.AdapterList {
		ib := types.IoBundleFromPhyAdapter(log, phyAdapter)
		// Fill in PCIlong, macaddr, unique
		_, err := checkAndFillIoBundle(ib)
		var missing []string
		if err != nil {
			missing = []string{err.Error()}
		}
		ib.Error.SetSourceErrors(types.ErrIoBundleMissingDevice{}, false, false, missing)
		currentIbPtr := aa.LookupIoBundlePhylabel(phyAdapter.Phylabel)
		if currentIbPtr == nil || currentIbPtr.HasAdapterChanged(log, phyAdapter) {

			log.Functionf("handlePhysicalIOAdapterListImpl: Adapter %s "+
				"add/modify: %+v", phyAdapter.Phylabel, ib)
			aa.AddOrUpdateIoBundle(log, *ib)

			aa.CheckBadUSBBundles()
			// check for mismatched PCI-ids and assignment groups and mark as errors
			aa.CheckBadAssignmentGroups(log, hyper.PCISameController)
			// Lookup since it could have changed
			ib = aa.LookupIoBundlePhylabel(ib.Phylabel)
			updatePortAndPciBackIoBundle(ctx, ib)
			// Reconcile SR-IOV VF creation on every steady-state pass.  The
			// !Initialized branch above only runs once at first boot; if the
			// controller bumps Vfs.Count after that (or republishes config with
			// a count that the kernel hasn't applied yet — e.g. sriov_numvfs is
			// reset to 0 on every reboot), setupVf must run again.  CreateVF is
			// idempotent (early-returns when numvfs already matches), so calling
			// it here on every event is cheap.
			if ib != nil && ib.Type == types.IoNetEthPF && ib.Vfs.Count > 0 {
				if err := setupVf(ib, aa, log); err != nil {
					err = fmt.Errorf("setupVf: %w", err)
					log.Error(err)
					ib.Error.Append(err)
				}
			}
		} else {
			log.Functionf("handlePhysicalIOAdapterListImpl: Adapter %s "+
				"- No Change", phyAdapter.Phylabel)
		}
	}
}

func setupVf(ib *types.IoBundle, aa *types.AssignableAdapters, log *base.LogObject) error {
	// Drive VF creation by the stable PCI BDF, not the kernel netdev name.
	// In the EVE-K path NIM may rename the PF (e.g. eth2 -> keth2) while
	// bridging it; if that rename overlaps CreateVF's link-up polling, a
	// name-anchored caller fails with "Link not found" and the static VF
	// IoBundle entries never get their PciLong/Ifname populated.
	if ib.PciLong == "" {
		return fmt.Errorf("setupVf: PF IoBundle %s has empty PciLong", ib.Phylabel)
	}

	if err := sriov.CreateVF(ib.PciLong, ib.Vfs.Count, log); err != nil {
		return fmt.Errorf("Failed to create VF for iface with PCI address %s: %w", ib.PciLong, err)
	}

	// Re-resolve the PF netdev name after CreateVF: the kernel may have
	// renamed it (NIM bridging) during VF creation.  GetVfByTimeout and the
	// per-VF MAC/VLAN setup still operate by ifname, so we must look up the
	// current one rather than reusing a possibly-stale pre-CreateVF name.
	exists, ifName := types.PciLongToIfname(log, ib.PciLong)
	if !exists {
		return fmt.Errorf("Failed to resolve ifname for PCI address %s after CreateVF", ib.PciLong)
	}

	vfs, err := sriov.GetVfByTimeout(sriov.VfCreationTimeout, ifName, ib.Vfs.Count)
	if err != nil {
		return fmt.Errorf("Failed to get VF for iface %s: %w", ifName, err)
	}

	// Two-phase per-VF setup.  Bind to vfio-pci FIRST, registration with AA
	// SECOND.  Reason: the bind is a pure sysfs operation with no dependency
	// on user config — it must succeed for kubelet to advertise the VF as an
	// allocatable resource.  createVfIoBundle, in contrast, may fail when the
	// device model has a per-VF MAC or VLAN and SetupVfHardwareAddr /
	// SetupVfVlan reject it (PF admin-down at that instant, kernel rejects
	// MAC, etc.).  Previous code returned on the first createVfIoBundle error,
	// leaving every subsequent VF in this PF driverless — observed in the
	// field as "one PF works, the other has 20 driverless VFs and zero
	// allocatable resources".
	//
	// New behaviour: bind every VF, log per-VF createVfIoBundle failures, and
	// keep going.  The VF still gets registered in AA (with whatever fields
	// were populated before the failure) so it remains addressable; the
	// kube path will reapply MAC via the VMI Interface anyway.
	var firstErr error
	for _, vf := range vfs.Data {
		if err := sriov.BindVFToVfioPCI(vf.PciLong); err != nil {
			log.Warnf("setupVf: bind VF %s to vfio-pci: %v", vf.PciLong, err)
			if firstErr == nil {
				firstErr = fmt.Errorf("bind VF %s: %w", vf.PciLong, err)
			}
		}

		vfIb, err := createVfIoBundle(*ib, vf)
		if err != nil {
			log.Errorf("setupVf: createVfIoBundle for VF %s (PF %s, idx %d): %v "+
				"— VF remains bound to vfio-pci; per-VF host MAC/VLAN not applied",
				vf.PciLong, ib.Ifname, vf.Index, err)
			if firstErr == nil {
				firstErr = fmt.Errorf("createVfIoBundle VF %s: %w", vf.PciLong, err)
			}
		}
		// Always register: vfIb is the partial bundle on error (createVfIoBundle
		// now returns what it built rather than zero-value), so AA tracks the VF
		// even if user-config application failed.
		aa.AddOrUpdateIoBundle(log, vfIb)
	}

	return firstErr
}

func createVfIoBundle(pfIb types.IoBundle, vf sriov.EthVF) (types.IoBundle, error) {
	vfIb := pfIb
	vfIb.Type = types.IoNetEthVF
	vfIb.Ifname = sriov.GetVfIfaceName(vf.Index, pfIb.Ifname)
	vfIb.Phylabel = sriov.GetVfIfaceName(vf.Index, pfIb.Phylabel)
	vfIb.Logicallabel = sriov.GetVfIfaceName(vf.Index, pfIb.Logicallabel)
	// Don't inherit the parent's AssignmentGroup since VFs will be part of another IOMMU group.
	vfIb.AssignmentGroup = sriov.GetVfIfaceName(vf.Index, pfIb.AssignmentGroup)
	vfIb.PciLong = vf.PciLong
	vfIb.VfParams = types.VfInfo{Index: vf.Index, VlanID: vf.VlanID, PFIface: pfIb.Ifname}
	vfUserConfig := pfIb.Vfs.GetInfo(vf.Index)
	if vfUserConfig == nil {
		// no specified configuration, return what it is
		return vfIb, nil
	}
	// On failure return the partially-built bundle (not zero-value) so the
	// caller (setupVf) can still register the VF in AssignableAdapters.
	// The kube path applies per-VM MAC via the VMI Interface anyway, so a
	// host-side admin MAC/VLAN failure here is non-fatal to passthrough.
	if vfUserConfig.Mac != "" {
		vfIb.MacAddr = vfUserConfig.Mac
		// netlink.LinkSetVfHardwareAddr must be called on the Physical Function link,
		// not the VF link — use pfIb.Ifname (e.g. "eth0"), not vfIb.Ifname ("eth0vf0").
		if err := sriov.SetupVfHardwareAddr(pfIb.Ifname, vfIb.MacAddr, vf.Index); err != nil {
			return vfIb, fmt.Errorf("setupVfHardwareAddr failed %s", err)
		}
	}
	if vfUserConfig.VlanID != 0 {
		// Use pfIb.Ifname (PF) for the same reason as above.
		// Use vfUserConfig.VlanID (user-configured), not vf.VlanID which is always
		// 0 for a freshly created VF (GetVf does not read the current VLAN from sysfs).
		if err := sriov.SetupVfVlan(pfIb.Ifname, vf.Index, vfUserConfig.VlanID); err != nil {
			return vfIb, fmt.Errorf("setupVfVlan failed %s", err)
		}
		// Persist the configured VLAN in VfParams so callers (e.g. hypervisor) know it.
		vfIb.VfParams.VlanID = vfUserConfig.VlanID
	}
	return vfIb, nil
}

func handlePhysicalIOAdapterListDelete(ctxArg interface{},
	key string, value interface{}) {

	phyAdapterList := value.(types.PhysicalIOAdapterList)
	ctx := ctxArg.(*domainContext)
	log.Functionf("handlePhysicalIOAdapterListDelete: ALL PhysicalIoAdapters " +
		"deleted")

	for index := range phyAdapterList.AdapterList {
		phylabel := phyAdapterList.AdapterList[index].Phylabel
		log.Functionf("handlePhysicalIOAdapterListDelete: Deleting Adapter %s",
			phylabel)
		handleIBDelete(ctx, phylabel)
	}
	ctx.publishAssignableAdapters()
	log.Functionf("handlePhysicalIOAdapterListDelete done")
}

// updatePortAndPciBackIoBundleAll is used when DeviceNetworkStatus might have changed
// the set of Ports hence we might need to move something in and out of pciback
// Sets ib.Error as appropriately and publishes the results
// XXX do we need to clear ib.Error?
func updatePortAndPciBackIoBundleAll(ctx *domainContext) {
	var anyChanged bool
	for i := range ctx.assignableAdapters.IoBundleList {
		ib := &ctx.assignableAdapters.IoBundleList[i]
		changed := updatePortAndPciBackIoBundle(ctx, ib)
		anyChanged = anyChanged || changed
	}
	if anyChanged {
		ctx.publishAssignableAdapters()
	}

	keepInHostUsbControllers := usbControllersWithoutPCIReserve(ctx.assignableAdapters.IoBundleList)
	for i := range keepInHostUsbControllers {
		for j := range keepInHostUsbControllers[i] {
			keepInHostUsbControllers[i][j].KeepInHost = true
		}
	}
}

// updatePortAndPciBackIoBundle determines whether IsPort should be set for
// the members in this bundle, and based on that whether it needs to be moved
// in or out of pciback
// Sets Error/ErrorTime if there is an error
func updatePortAndPciBackIoBundle(ctx *domainContext, ib *types.IoBundle) (changed bool) {

	log.Functionf("updatePortAndPciBackIoBundle(%d %s %s)",
		ib.Type, ib.Phylabel, ib.AssignmentGroup)
	aa := ctx.assignableAdapters
	var list []*types.IoBundle

	if ib.AssignmentGroup != "" {
		list = aa.LookupIoBundleGroup(ib.AssignmentGroup)
	} else {
		list = append(list, ib)
	}

	// The group being processed, and the members the controller's model actually
	// listed in it, so members EVE adds via ExpandControllers can be flagged.
	reqGroup := ib.AssignmentGroup
	origGroup := make(map[*types.IoBundle]bool, len(list))
	for _, m := range list {
		origGroup[m] = true
	}
	// Per-bundle advisories for model inconsistencies worked around below;
	// recorded as warnings on ib.Error so the controller is informed.
	modelWarnings := map[*types.IoBundle][]string{}

	keepInHostUsbControllers := usbControllersWithoutPCIReserve(ctx.assignableAdapters.IoBundleList)

	// Is any member a network port?
	// We look across all members in the assignment group (expanded below
	// for safety when the model is incorrect) and if any member is a port
	// providing network connectivity (therefore needed to be kept in the host),
	// we set it for all the members.
	isPort := false
	// Keep device in the host?
	// Note that without isPort enabled assignments still take precedence.
	keepInHost := false
	// expand list to include other PCI functions on the same PCI controller
	// since they need to be treated as part of the same bundle even if the
	// EVE controller doesn't know it
	list = aa.ExpandControllers(log, list, hyper.PCISameController)
	for _, ib := range list {
		if !origGroup[ib] {
			// EVE pulled this member into the group (ExpandControllers) because
			// it shares a PCI controller with a member the controller listed.
			modelWarnings[ib] = append(modelWarnings[ib], fmt.Sprintf(
				"adapter %s (logicallabel %s, ifname %q, PCI %s) was added to "+
					"assignment group %q because it shares a PCI controller with a "+
					"group member, though the controller's model did not list it there",
				ib.Phylabel, ib.Logicallabel, ib.Ifname, ib.PciLong, reqGroup))
		}
		switch {
		case ib.Type.IsNet() &&
			types.IsPort(ctx.deviceNetworkStatus, ib.Ifname, ib.PciLong):
			// Match by PCI as well as ifname: recognize an in-use port even
			// when the kernel name differs from the model (ethN vs enpNsN), so
			// it is not wrongly reserved to pciback.
			isPort = true
			keepInHost = true
			if ib.PciLong != "" &&
				!types.IsPort(ctx.deviceNetworkStatus, ib.Ifname, "") {
				// Matched by PCI only — model ifname doesn't match the kernel.
				modelWarnings[ib] = append(modelWarnings[ib], fmt.Sprintf(
					"adapter %s (logicallabel %s, model ifname %q, PCI %s) does not "+
						"match the kernel-assigned interface name; matched to the "+
						"in-use network port by PCI address and kept in the host",
					ib.Phylabel, ib.Logicallabel, ib.Ifname, ib.PciLong))
			}
		case ib.PciLong != "" && !ib.Type.IsNet() &&
			types.IsPort(ctx.deviceNetworkStatus, "", ib.PciLong):
			// Model types this device as non-network, but its PCI backs a live
			// network port; keep it in the host rather than reserve to pciback.
			keepInHost = true
			modelWarnings[ib] = append(modelWarnings[ib], fmt.Sprintf(
				"adapter %s (logicallabel %s, ifname %q, PCI %s) is modeled as "+
					"non-network type %d but that PCI address is in use as a network "+
					"port; kept in the host instead of assigning it to pciback",
				ib.Phylabel, ib.Logicallabel, ib.Ifname, ib.PciLong, ib.Type))
		}
		if ib.Type == types.IoNetWLAN || ib.Type == types.IoNetWWAN {
			// Do not put unused wireless devices (unassigned and not associated with any network) into pciback,
			// instead let EVE to properly un-configure them (e.g. turn off radio transmission).
			// But note that IO assignments take precedence and if any member of the same group
			// is assigned to an application, EVE will not be able to manage the state of the wireless device.
			keepInHost = true
		}
		if ctx.usbAccess && (ib.Type == types.IoUSB || ib.Type == types.IoUSBController) {
			keepInHost = true
		}
		if ctx.vgaAccess && ib.Type == types.IoHDMI {
			// only return VGA devices that were marked as boot devices.
			// console output won't be visible on others anyway
			// it allows us to debug issues with GPUs assigned to applications
			if keep, err := isBootVga(ib.PciLong); err == nil {
				keepInHost = keep
			} else {
				log.Errorf("Couldn't get boot_vga statues for VGA device %s", ib.PciLong)
				log.Error(err)
			}
		}
		if ib.Type == types.IoNVME && zfsutil.NVMEIsUsed(log, ctx.subZFSPoolStatus.GetAll(), ib.PciLong) {
			keepInHost = true
		}
		if ib.Type == types.IoNetEthPF {
			keepInHost = true
		}
		if ib.Type == types.IoCAN || ib.Type == types.IoVCAN {
			keepInHost = true
		}
		_, found := keepInHostUsbControllers[ib.PciLong]
		if found {
			keepInHost = true
		}
	}
	// After the per-member rules, so the boot-VGA rule cannot undo it.
	shared := slices.ContainsFunc(list, types.IsSharedHostDevice)
	if shared {
		keepInHost = true
	}

	log.Functionf("updatePortAndPciBackIoBundle(%d %s %s) isPort %t keepInHost %t members %d",
		ib.Type, ib.Phylabel, ib.AssignmentGroup, isPort, keepInHost, len(list))
	// The move worker takes GPU groups out of the host, and back when they
	// are Shared. A group kept for other reasons (the boot VGA for the
	// console) goes back at once as before, so the console can use it right
	// after; one backing a network port keeps the path below, which also
	// renames the interface.
	hostSharable := !isPort && slices.ContainsFunc(list, types.IsHostSharable) &&
		(shared || !keepInHost)
	anyChanged := false
	for _, ib := range list {
		if ib.UsbAddr != "" || ib.UsbProduct != "" {
			// this is usb device forwarding, so usbmanager cares for not passing through network devices
			continue
		}
		var changed bool
		var err error
		if hostSharable {
			// The move itself is reconcileHostMove's, done in a worker.
			changed = ib.KeepInHost != keepInHost || ib.IsPort != isPort
			ib.KeepInHost, ib.IsPort = keepInHost, isPort
		} else {
			changed, err = updatePortAndPciBackIoMember(ctx, ib, isPort, keepInHost)
		}
		anyChanged = anyChanged || changed
		// Reconcile only this loop's own error sources; leave others
		// (collision, assignment-group, missing-device, rename) to their owners.
		var pcibackErr []string
		if err != nil {
			pcibackErr = []string{err.Error()}
			log.Error(err)
		}
		ib.Error.SetSourceErrors(types.ErrIoBundlePcibackOp{}, false, false, pcibackErr)
		ib.Error.SetSourceErrors(types.ErrIoBundleModelInconsistency{}, true, false, modelWarnings[ib])
		for _, w := range modelWarnings[ib] {
			log.Warn(w)
		}
	}
	if hostSharable {
		anyChanged = reconcileHostMove(ctx, hostMoveKey(ib), list, keepInHost) || anyChanged
	} else {
		anyChanged = forgetHostMove(ctx, hostMoveKey(ib), list) || anyChanged
	}
	return anyChanged
}

// updatePortAndPciBackIoMember moves device in or out of pciback and updates IsPort and KeepInHost.
// Side note: IsPort=true implies KeepInHost=true.
// XXX move all members and once and fall back on failure?
func updatePortAndPciBackIoMember(ctx *domainContext, ib *types.IoBundle, isPort, keepInHost bool) (changed bool, err error) {

	log.Functionf("updatePortAndPciBackIoMember(%d %s %s) isPort %t keepInHost %t",
		ib.Type, ib.Phylabel, ib.AssignmentGroup, isPort, keepInHost)
	if ib.KeepInHost != keepInHost {
		ib.KeepInHost = keepInHost
		changed = true
	}
	if ib.IsPort != isPort {
		ib.IsPort = isPort
		changed = true
		log.Warnf("updatePortAndPciBackIoMember(%d, %s, %s): EVE port",
			ib.Type, ib.Phylabel, ib.AssignmentGroup)
		if ib.UsedByUUID != nilUUID {
			err = fmt.Errorf("adapter %s (group %s, type %d) is used by %s; can not be used as EVE port",
				ib.Phylabel, ib.AssignmentGroup, ib.Type,
				ib.UsedByUUID.String())
			return changed, err
		}
	}
	if changed && ib.KeepInHost && ib.UsedByUUID == nilUUID && ib.IsPCIBack {
		log.Functionf("updatePortAndPciBackIoMember(%d, %s, %s) take back from pciback",
			ib.Type, ib.Phylabel, ib.AssignmentGroup)
		if ib.PciLong != "" {
			log.Functionf("updatePortAndPciBackIoMember: Removing %s (%s) from pciback",
				ib.Phylabel, ib.PciLong)
			err = hyper.PCIRelease(ib.PciLong)
			if err != nil {
				err = fmt.Errorf("adapter %s (group %s, type %d) PCI ID %s; not released by hypervisor: %v",
					ib.Phylabel, ib.AssignmentGroup, ib.Type,
					ib.PciLong, err)
				return changed, err
			}
			if ib.IsPort {
				// Seems like like no risk for race; when we return
				// from above the driver has been attached and
				// any ifname has been registered.
				found, ifname := types.PciLongToIfname(log, ib.PciLong)
				if !found {
					err = fmt.Errorf("adapter %s (group %s type %d) PCI ID %s not found after released by hypervisor",
						ib.Phylabel, ib.AssignmentGroup, ib.Type,
						ib.PciLong)
					return changed, err
				}
				if ifname != ib.Ifname {
					log.Warnf("Found: %d %s %s at %s",
						ib.Type, ib.Phylabel, ib.Ifname,
						ifname)
					types.IfRename(log, ifname, ib.Ifname)
				}
			}
		}
		ib.IsPCIBack = false
		// Verify that it has been returned from pciback
		_, err = types.IoBundleToPci(log, ib)
		if err != nil || ib.UsbAddr != "" {
			err = fmt.Errorf("adapter %s (group %s type %d) PCI ID %s not found: %v",
				ib.Phylabel, ib.AssignmentGroup, ib.Type,
				ib.PciLong, err)
			return changed, err
		}
	}

	if !ib.KeepInHost && !ib.IsPCIBack {
		if ib.UsedByUUID != nilUUID {
			// Adapter is in active use by a domain — don't rebind to
			// pciback.  For NOHYPE containers the adapter was
			// intentionally released from pciback so the kernel
			// network interface can be moved into the container's
			// network namespace.  Without this guard,
			// updatePortAndPciBackIoBundleAll (triggered by DNS or
			// adapter-list changes) would immediately rebind the
			// device to vfio-pci, destroying the interface before
			// the OCI prestart hook can move it.
			log.Functionf("Not assigning %s (%s) to pciback — in use by %s",
				ib.Phylabel, ib.PciLong, ib.UsedByUUID)
		} else if errStr := ib.Error.HardErrorString(); errStr != "" {
			log.Warningf("Not assigning %s (%s) to pciback due to error: %s at %s",
				ib.Phylabel, ib.PciLong, errStr, ib.Error.ErrorTime())
		} else if ctx.deviceNetworkStatus.Testing && ib.Type.IsNet() &&
			ib.Type != types.IoNetEthVF {
			// A VF is never an EVE port, so it is not held back.
			log.Noticef("Not assigning %s (%s) to pciback due to Testing",
				ib.Phylabel, ib.PciLong)
		} else if ib.PciLong != "" && ib.UsbAddr == "" {
			log.Noticef("Assigning %s (%s) to pciback",
				ib.Phylabel, ib.PciLong)
			err := hyper.PCIReserve(ib.PciLong)
			if err != nil {
				return changed, err
			}
			ib.IsPCIBack = true
			changed = true
		}
	}
	return changed, nil
}

// checkAndFillIoBundle checks if PCI devices exists, and extracts information like PciLong
// (if not set) MacAddr, and Unique
// Returns changed bool and error for non-existent devices
func checkAndFillIoBundle(ib *types.IoBundle) (bool, error) {

	log.Functionf("checkAndFillIoBundle(%d %s %s)", ib.Type, ib.Phylabel, ib.AssignmentGroup)
	changed := false
	if ib.Type.IsNet() && ib.MacAddr == "" {
		ib.MacAddr = getMacAddr(ib.Ifname)
		changed = true
		log.Functionf("checkAndFillIoBundle(%d %s %s) found macaddr %s",
			ib.Type, ib.Ifname, ib.AssignmentGroup, ib.MacAddr)
	}

	// For a new PCI device we check if it exists in hardware/kernel
	long, err := types.IoBundleToPci(log, ib)
	if err != nil {
		log.Error(err)
		return changed, err
	}
	if long == "" {
		return changed, nil
	}
	// This is a PCI device
	ib.PciLong = long
	changed = true
	log.Functionf("checkAndFillIoBundle(%d %s %s) found long %s",
		ib.Type, ib.Phylabel, ib.AssignmentGroup, long)

	// Save somewhat Unique string for debug
	found, unique := types.PciLongToUnique(log, long)
	if !found {
		errStr := fmt.Sprintf("checkAndFillIoBundleIoBundle(%d %s %s) %s unique not found",
			ib.Type, ib.Phylabel, ib.AssignmentGroup, long)
		log.Warn(errStr)
	} else {
		ib.Unique = unique
		changed = true
		log.Functionf("checkAndFillIoBundle(%d %s %s) %s found unique %s",
			ib.Type, ib.Phylabel, ib.AssignmentGroup, long, unique)
	}

	// VFs declared statically in the device model (Type=IoNetEthVF) come
	// from IoBundleFromPhyAdapter, which doesn't populate VfParams at all.
	// The result is every static VF lands in AA with VfParams.Index=0 and
	// VfParams.PFIface="" — which breaks both the kube SR-IOV pool builder
	// (every pool would be named *_vf0) and attachSRIOVInterfaces (every
	// NAD reference resolves to "<pf>-vf0").  Patch both fields here so
	// downstream consumers see correct values.
	//
	// Index source: the phylabel encodes the VF index (e.g. "eth2vf5").
	// We prefer the phylabel over a fresh sysfs walk because phylabels are
	// stable user-facing identifiers; sysfs ordering can shift across
	// kernel versions for ARI-disabled / multi-function devices.
	//
	// PFIface source: sysfs (/sys/bus/pci/devices/<vf-bdf>/physfn/net/<ifname>).
	// We do NOT use the PF name parsed from phylabel because NIM may have
	// renamed it (e.g. eth2 -> keth2 when bridging); sysfs always reflects
	// the current netdev name.
	if ib.Type == types.IoNetEthVF {
		if ib.VfParams.PFIface == "" {
			pfIface, err := sriov.GetPFIfaceFromVFBDF(long)
			if err != nil {
				log.Warnf("checkAndFillIoBundle(%s %s): can't resolve PF ifname for VF %s: %v",
					ib.Phylabel, ib.AssignmentGroup, long, err)
			} else {
				ib.VfParams.PFIface = pfIface
				changed = true
				log.Functionf("checkAndFillIoBundle(%s %s) %s VF parent PFIface=%s",
					ib.Phylabel, ib.AssignmentGroup, long, pfIface)
			}
		}
		// Always re-derive Index from Phylabel — IoBundleFromPhyAdapter
		// leaves it at 0, and an Index of 0 is indistinguishable from
		// "uninitialised" vs "actually VF 0", so we can't trust a zero
		// value as authoritative.  Re-deriving is idempotent.
		if idx, _, err := sriov.ParseVfIfaceName(ib.Phylabel); err == nil {
			if ib.VfParams.Index != idx {
				ib.VfParams.Index = idx
				changed = true
				log.Functionf("checkAndFillIoBundle(%s %s) %s VF index=%d (from phylabel)",
					ib.Phylabel, ib.AssignmentGroup, long, idx)
			}
		} else {
			log.Warnf("checkAndFillIoBundle(%s %s): can't parse VF index from phylabel: %v",
				ib.Phylabel, ib.AssignmentGroup, err)
		}
	}
	return changed, nil
}

func getMacAddr(ifname string) string {
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		log.Errorf("Can't find ifname %s", ifname)
		return ""
	}
	if link.Attrs().HardwareAddr == nil {
		return ""
	}
	return link.Attrs().HardwareAddr.String()
}

// Check if anything moved around and log warning
func checkIoBundleAll(ctx *domainContext) {
	for i := range ctx.assignableAdapters.IoBundleList {
		ib := &ctx.assignableAdapters.IoBundleList[i]
		err := checkIoBundle(ctx, ib)
		if err != nil {
			log.Warnf("checkIoBundleAll failed for %d: %s", i, err)
		}
	}
}

// Check if the name to pci-id or Mac Address has changed. Indication of confusion.
// We track a mostly unique string to see if the underlying firmware node has
// changed in addition to the name to pci-id lookup.
func checkIoBundle(ctx *domainContext, ib *types.IoBundle) error {

	if ib.Type.IsNet() && ib.MacAddr != "" {
		macAddr := getMacAddr(ib.Phylabel)
		// Will be empty string if adapter is assigned away
		if macAddr != "" && macAddr != ib.MacAddr {
			errStr := fmt.Sprintf("IoBundle(%d %s %s) changed MacAddr from %s to %s",
				ib.Type, ib.Phylabel, ib.AssignmentGroup,
				ib.MacAddr, macAddr)
			return errors.New(errStr)
		}
	}
	long, err := types.IoBundleToPci(log, ib)
	if err != nil {
		// Disappeared or different PCI ID?
		return err
	}
	if long == "" {
		// Not PCI
		return nil
	}
	found, unique := types.PciLongToUnique(log, long)
	if !found {
		errStr := fmt.Sprintf("IoBundle(%d %s %s) %s unique %s not found",
			ib.Type, ib.Phylabel, ib.AssignmentGroup,
			long, ib.Unique)
		log.Warn(errStr)
	} else if unique != ib.Unique && ib.Unique != "" {
		errStr := fmt.Sprintf("IoBundle(%d %s %s) changed unique from %s to %s",
			ib.Type, ib.Phylabel, ib.AssignmentGroup,
			ib.Unique, unique)
		return errors.New(errStr)
	}
	return nil
}

// Move the USB controllers to/from pciback based on usbAccess
// Also enable/disable usbhid and related mouse/keyboard based on that
// XXX should we have a separate knob for HID and for usb-storage?
func updateUsbAccess(ctx *domainContext) {

	log.Functionf("updateUsbAccess(%t)", ctx.usbAccess)
	if !ctx.usbAccess {
		removeUSBfromKernel()
	} else {
		addUSBtoKernel()
	}
	updatePortAndPciBackIoBundleAll(ctx)
	checkIoBundleAll(ctx)
}

// isBootVga reports whether the PCI device carries the host console
// framebuffer. Indirection so that tests can fake sysfs.
var isBootVga = func(long string) (bool, error) {
	return types.PCIIsBootVga(log, long)
}

// bootVgaAssignedToApp reports whether the boot VGA display - the device the
// host console framebuffer lives on, typically the Intel iGPU - is assigned to
// an application.
func bootVgaAssignedToApp(ctx *domainContext) bool {
	if ctx.assignableAdapters == nil {
		return false
	}
	for i := range ctx.assignableAdapters.IoBundleList {
		ib := &ctx.assignableAdapters.IoBundleList[i]
		if ib.Type != types.IoHDMI || ib.UsedByUUID == nilUUID ||
			ib.PciLong == "" {
			continue
		}
		bootVga, err := isBootVga(ib.PciLong)
		if err != nil {
			log.Errorf("Couldn't get boot_vga status for VGA device %s: %v",
				ib.PciLong, err)
			continue
		}
		if bootVga {
			return true
		}
	}
	return false
}

// vgaConsoleOff detaches the host console from the VGA display:
//
//  1. Switch to the next free Virtual Terminal (VT), so screen goes black
//  2. Detach all active VTs
//  3. Unbind all framebuffer drivers
//
// No-op if the console has already been detached.
func vgaConsoleOff() {
	if vgaSwitch {
		return
	}

	// Get active TTY, in case of error just consider tty2 which is
	// the one used by TUI Monitor
	ttyDev, err := getActiveTTY()
	if err != nil {
		log.Errorf("Fail to get active TTY: %v", err)
		currentTTY = 2
	} else {
		re := regexp.MustCompile("tty([0-9]+)")
		match := re.FindStringSubmatch(ttyDev)
		if len(match) != 2 {
			log.Errorf("Fail to get active TTY index")
			currentTTY = 2
		} else {
			index, err := strconv.Atoi(match[1])
			if err != nil {
				log.Errorf("Fail to get active TTY index: %v", err)
				currentTTY = 2
			} else {
				currentTTY = index
			}
		}
	}

	freeVT, err := findFreeVT()
	if err != nil {
		// In case of error, just use a higher VT
		log.Errorf("Cannot find a free VT: %v", err)
		freeVT = 9
	}
	if err := chvt(freeVT); err != nil {
		log.Errorf("Cannot switch to VT: %v", err)
	}
	if err := vtUnbindAll(); err != nil {
		log.Errorf("Cannot unbind Virtual Terminals: %v", err)
	}
	if err := fbUnbindAll(); err != nil {
		log.Errorf("Cannot unbind framebuffer drivers: %v", err)
	}

	vgaSwitch = true
}

// vgaConsoleOn undoes vgaConsoleOff:
//
//  1. Re-bind framebuffer drivers
//  2. Restore activated VTs
//  3. Switch back to the last active TTY
//
// No-op if the console was never detached.
func vgaConsoleOn() {
	if !vgaSwitch {
		return
	}

	if err := fbBindAll(); err != nil {
		log.Errorf("Cannot bind framebuffer drivers: %v", err)
	}
	if err := vtBindAll(); err != nil {
		log.Errorf("Cannot bind Virtual Terminals: %v", err)
	}
	if err := chvt(currentTTY); err != nil {
		log.Errorf("Cannot switch to VT: %v", err)
	}

	vgaSwitch = false
}

// vgaConsoleWanted reports whether the host console should be attached to the
// VGA display. Besides debug.enable.vga, an assigned boot VGA display keeps the
// console off: the framebuffer drivers keep the boot framebuffer - which for an
// iGPU lives in its stolen memory - mapped and in use, which corrupts the
// display once the guest drives the same hardware.
func vgaConsoleWanted(ctx *domainContext) bool {
	return ctx.vgaAccess && !bootVgaAssignedToApp(ctx)
}

// updateVgaAccess aligns the host VGA console with the debug.enable.vga setting
// and with the current adapter assignments.
func updateVgaAccess(ctx *domainContext) {
	log.Functionf("updateVgaAccess(%t)", ctx.vgaAccess)

	if vgaConsoleWanted(ctx) {
		// If VGA is disabled, we need to first bring any VGA PCIe adapter back
		updatePortAndPciBackIoBundleAll(ctx)
		checkIoBundleAll(ctx)
		vgaConsoleOn()
		return
	}

	vgaConsoleOff()

	updatePortAndPciBackIoBundleAll(ctx)
	checkIoBundleAll(ctx)
}

func updateConsoleAccess(ctx *domainContext) {
	log.Functionf("updateConsoleAccess(%t)", ctx.consoleAccess)
	if ctx.consoleAccess {
		startGetty(log)
	} else {
		stopGetty(log)
	}
}

// isDeviceOnboarded reports whether the device has already been onboarded to a
// controller.
func isDeviceOnboarded(ps *pubsub.PubSub) bool {
	sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedclient",
		MyAgentName: agentName,
		TopicImpl:   types.OnboardingStatus{},
		Persistent:  true,
		Activate:    false,
	})
	if err != nil {
		log.Errorf("isDeviceOnboarded: subscription failed: %v", err)
		return false
	}
	defer sub.Close()
	// Activate() populates a persistent subscription synchronously from the
	// on-disk JSON, so GetAll() below observes the persisted status.
	if err := sub.Activate(); err != nil {
		log.Errorf("isDeviceOnboarded: activate failed: %v", err)
		return false
	}
	for _, st := range sub.GetAll() {
		if status, ok := st.(types.OnboardingStatus); ok &&
			status.DeviceUUID != nilUUID {
			return true
		}
	}
	return false
}

// Track which ones of these are loaded
// loaded starts off as TS_NONE at boot since we don't know the state
// in the kernel.
type loadedDriver struct {
	driverName string
	loaded     types.TriState
}

var usbDrivers = []loadedDriver{
	{"usbhid", types.TS_NONE},
	{"usbkbd", types.TS_NONE},
	{"usbmouse", types.TS_NONE},
	{"usb_storage", types.TS_NONE},
}

// Enable the above drivers; record which ones loaded
func addUSBtoKernel() {

	log.Functionf("addUSBtoKernel()")
	for i := range usbDrivers {
		drv := &usbDrivers[i]
		if drv.loaded == types.TS_ENABLED {
			log.Errorf("drober %s already loaded",
				drv.driverName)
			continue
		}
		if err := doModprobe(drv.driverName, true); err != nil {
			log.Errorf("modprobe failed to add %s: %s",
				drv.driverName, err)
			drv.loaded = types.TS_DISABLED
		} else {
			drv.loaded = types.TS_ENABLED
		}
	}
}

// Disable usbhid etc
func removeUSBfromKernel() bool {

	log.Functionf("removeUSBfromKernel()")
	ret := true
	for i := range usbDrivers {
		drv := &usbDrivers[i]
		if drv.loaded == types.TS_DISABLED {
			log.Functionf("driver %s not loaded; no unload",
				drv.driverName)
			continue
		}
		if err := doModprobe(drv.driverName, false); err != nil {
			log.Errorf("modprobe failed to remove %s: %s",
				drv.driverName, err)
			ret = false
		} else {
			drv.loaded = types.TS_DISABLED
		}
	}
	return ret
}

// Initialize (create and enable) Virtual CAN device
func setupVCAN(ib *types.IoBundle) error {
	vcan, err := canbus.AddVCANLink(ib.Ifname)
	if err != nil {
		return err
	}
	err = canbus.LinkSetUp(vcan)
	if err != nil {
		return err
	}
	return nil
}

// Initialize physical CAN device
func setupCAN(ib *types.IoBundle) error {
	canIf, err := canbus.GetCANLink(ib.Ifname)
	if err != nil {
		return err
	}
	err = canbus.SetupCAN(canIf, ib.Cbattr)
	if err != nil {
		return err
	}
	err = canbus.LinkSetUp(canIf)
	if err != nil {
		return err
	}
	return nil
}

func doModprobe(driver string, add bool) error {
	cmd := "modprobe"
	args := []string{}
	if !add {
		args = append(args, "-r")
	}
	args = append(args, driver)
	log.Functionf("Calling command %s %v\n", cmd, args)
	stdoutStderr, err := base.Exec(log, cmd, args...).CombinedOutput()
	if err != nil {
		log.Error(err)
		log.Errorf("modprobe output: %s", stdoutStderr)
		return err
	}
	return nil
}

func handleIBDelete(ctx *domainContext, phylabel string) {

	log.Noticef("handleIBDelete(%s) len %d", phylabel,
		len(ctx.assignableAdapters.IoBundleList))
	aa := ctx.assignableAdapters

	ib := aa.LookupIoBundlePhylabel(phylabel)
	if ib == nil {
		log.Functionf("handleIBDelete: Adapter ( %s ) not found", phylabel)
		return
	}

	if ib.IsPCIBack {
		log.Functionf("handleIBDelete: Assigning %s (%s) back",
			ib.Phylabel, ib.PciLong)
		if ib.PciLong != "" {
			err := hyper.PCIRelease(ib.PciLong)
			if err != nil {
				log.Errorf("handleIBDelete(%d %s %s) PCIRelease %s failed %v",
					ib.Type, ib.Phylabel, ib.AssignmentGroup, ib.PciLong, err)
			}
			ib.IsPCIBack = false
		}
	}
	// Create a new list with everything but "ib" included
	replace := types.AssignableAdapters{Initialized: true,
		IoBundleList: make([]types.IoBundle, 0, len(aa.IoBundleList)-1)}
	for _, e := range aa.IoBundleList {
		if e.Type == ib.Type && e.Phylabel == ib.Phylabel {
			continue
		}
		replace.IoBundleList = append(replace.IoBundleList, e)
	}
	*ctx.assignableAdapters = replace
	log.Noticef("handleIBDelete(%s) done len %d", phylabel,
		len(ctx.assignableAdapters.IoBundleList))
	checkIoBundleAll(ctx)
}

func getAndPublishCapabilities(ctx *domainContext, hyper hypervisor.Hypervisor) error {
	capabilities, err := hyper.GetCapabilities()
	if err != nil {
		return fmt.Errorf("cannot get capabilities: %v", err)
	}
	// Placement needs the topology as well as the hypervisor's pinning.
	if ctx.cpuPlacement.placer.Degraded() {
		capabilities.CPUTopologyPinning = false
	}
	return ctx.pubCapabilities.Publish("global", *capabilities)
}

func lookupCapabilities(ctx *domainContext) (*types.Capabilities, error) {
	c, err := ctx.pubCapabilities.Get("global")
	if err != nil {
		return nil, fmt.Errorf("cannot lookup capabilities: %w", err)
	}
	capabilities, ok := c.(types.Capabilities)
	if !ok {
		log.Fatalf("Unexpected type from pubCapabilities: %T", c)
	}
	return &capabilities, nil
}

func getDmiSystemInfo(dmi *types.DmiSystemInfo) {
	validate := func(a string) string {
		a = strings.TrimSpace(a)
		if strings.Contains(a, ",") {
			logrus.Warnf("Invalid value: %s", a)
			return ""
		}
		return a
	}

	dmidecode := func(arg string) string {
		cmd := exec.Command("dmidecode", "-s", arg)
		output, err := cmd.CombinedOutput()
		if err != nil {
			logrus.Warnf("Failed to run dmidecode %s : %v", arg, err)
			return ""
		}

		return validate(string(output))
	}

	dmi.Manufacturer = validate(dmidecode("system-manufacturer"))
	dmi.ProductName = validate(dmidecode("system-product-name"))
	dmi.Version = validate(dmidecode("system-version"))
	dmi.SerialNumber = validate(dmidecode("system-serial-number"))
	dmi.SKUNumber = validate(dmidecode("system-sku-number"))
	dmi.Family = validate(dmidecode("system-family"))
	dmi.UUID = validate(dmidecode("system-uuid"))
	if dmi.UUID != "" {
		_, err := uuid.FromString(dmi.UUID)
		if err != nil {
			logrus.Warnf("Invalid UUID: %s", dmi.UUID)
			dmi.UUID = ""
		}
	}
}
