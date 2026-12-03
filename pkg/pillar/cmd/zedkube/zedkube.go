// Copyright (c) 2024 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/agentbase"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/cipher"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	utils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/eve/pkg/pillar/utils/wait"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

const (
	agentName = "zedkube"
	// Time limits for event loop handlers
	errorTime            = 3 * time.Minute
	warningTime          = 40 * time.Second
	stillRunningInterval = 25 * time.Second
	logcollectInterval   = 10
	// kubeStatsInterval : how often cluster stats and service health are collected (seconds).
	// Stats are only published by the elected leader and are less latency-sensitive than
	// app-status or log collection, so a longer interval is acceptable.
	kubeStatsInterval = 30
	kubeCfgInterval   = 60
	// kubeAppNetInterval : how often this node re-derives the synthesized AppNetworkConfig
	// for directly-deployed Kubernetes workloads scheduled here, and the per-pod routing
	// markers (seconds). Pod/ReplicaSet watches (see kubeappnetwatch.go) are the primary,
	// low-latency trigger; this periodic sweep is now just a backstop for whatever a watch
	// reconnect gap might miss, hence the longer interval than before.
	kubeAppNetInterval = 60
	// kubeAppNetDebounce bounds how long reconcileKubeAppNetworks waits after a
	// pod/ReplicaSet watch event before actually running, so that a burst of events (many
	// pods created/deleted together) collapses into a single reconcile instead of one per
	// event.
	kubeAppNetDebounce = 500 * time.Millisecond
	// kubeAppWatchRetryDelay: how long to wait before re-establishing a pod/ReplicaSet watch
	// after its result channel closes (expiry, transient API error, …).
	kubeAppWatchRetryDelay = 5 * time.Second
	// pruneStaleMasterInterval: how often the elected leader re-evaluates the
	// k8s control-plane Node list against EdgeNodeClusterConfig.MasterNodeIDs
	// (seconds). Acts as a safety net for the event-driven sweep so transient
	// kube-API failures and the boot race where ENCC arrives before leader
	// election settles are self-healing instead of stuck-until-next-config.
	pruneStaleMasterInterval = 600
	// pruneStaleMasterRetryInterval: how often a sweep that could not run is
	// retried (seconds), see pruneStaleMasterDue.
	pruneStaleMasterRetryInterval = 30
	// longhornDiskReservedErrRelogInterval: how often a still-unchanged
	// applyLonghornDiskReserved failure is re-logged at Error level. That
	// reconcile runs every kubeCfgInterval forever with no success latch, so
	// unthrottled logging would bury the journal during any lengthy kube-API
	// or Longhorn outage.
	longhornDiskReservedErrRelogInterval = 30 * time.Minute

	inlineCmdKubeClusterUpdateStatus = "pubKubeClusterUpdateStatus"
	inlineCmdVmiDetach               = "vmiDetach"
)

var (
	logger *logrus.Logger
	log    *base.LogObject
)

// GetKubePodsError is used to check and handle get kube pods error
type GetKubePodsError struct {
	getKubePodsErrorTime    time.Time
	processedErrorCondition bool
}

type zedkube struct {
	agentbase.AgentBase
	globalConfig             *types.ConfigItemValueMap
	subAppInstanceConfig     pubsub.Subscription
	subAppNetworkStatus      pubsub.Subscription
	subNetworkInstanceStatus pubsub.Subscription
	subAssignableAdapters    pubsub.Subscription
	subGlobalConfig          pubsub.Subscription
	subDeviceNetworkStatus   pubsub.Subscription
	subEdgeNodeClusterConfig pubsub.Subscription
	subZedAgentStatus        pubsub.Subscription

	// kubeAppNetTrigger is signalled (non-blocking, coalesced) by watchKubeAppWorkloads on
	// every Pod/ReplicaSet change, so reconcileKubeAppNetworks runs promptly instead of
	// waiting for the next kubeAppNetInterval backstop tick. Buffered to size 1: a pending,
	// unconsumed signal already covers any further events until it is drained.
	kubeAppNetTrigger chan struct{}

	subControllerCert    pubsub.Subscription
	subEdgeNodeCert      pubsub.Subscription
	cipherMetrics        *cipher.AgentMetrics
	pubCipherBlockStatus pubsub.Publication
	pubCipherMetrics     pubsub.Publication

	pubEdgeNodeClusterStatus pubsub.Publication
	pubENClusterAppStatus    pubsub.Publication
	pubKubeClusterInfo       pubsub.Publication
	// pubKubeNodeInfo is a per-node-keyed republish of node health, kept
	// current by every node regardless of the stats lease -- unlike
	// pubKubeClusterInfo, which only the stats leader maintains. Other
	// agents subscribe to this to look up a peer's health without their
	// own live API call.
	pubKubeNodeInfo     pubsub.Publication
	pubLeaderElectInfo  pubsub.Publication
	pubKubeUserServices pubsub.Publication

	subNodeDrainRequestZA  pubsub.Subscription
	subNodeDrainRequestBoM pubsub.Subscription
	pubNodeDrainStatus     pubsub.Publication

	pubKubeConfig pubsub.Publication

	// AppNetworkConfig synthesized for directly-deployed Kubernetes workloads on this node.
	pubKubeAppNetworkConfig pubsub.Publication

	networkInstanceStatusMap sync.Map
	ioAdapterMap             sync.Map
	deviceNetworkStatus      types.DeviceNetworkStatus
	clusterConfig            types.EdgeNodeClusterConfig
	// pruneStaleMasterPending is set while the last stale-master sweep did
	// not complete, and pruneStaleMasterLast is when one last did.
	pruneStaleMasterPending    bool
	pruneStaleMasterLast       time.Time
	appLogStarted              bool
	appContainerLogger         *logrus.Logger
	clusterIPIsReady           bool
	lastPublishedClusterIfName string
	nodeuuid                   string
	nodeName                   string
	// kubeComponentsGate tells whether kube-init is done with the kube
	// component update pass of this boot.
	kubeComponentsGate *kubeapi.KubeComponentsGate
	// statsElection arbitrates the stats collector and the node-prune sweep.
	// appOpElection decides the one node allowed to act on an app whose
	// designated node is down, isDecisionNode included. elections is every
	// election this agent runs, so that controller reachability drives all
	// of them alike.
	statsElection *leaderElection
	appOpElection *leaderElection
	elections     []*leaderElection
	// lastConfigGetStatus is the ConfigGetStatus this agent last acted on,
	// and electionStopTimer debounces a fall to a failure value. Both are
	// touched only from handleControllerStatusChange, on the main loop.
	// The zero ConfigGetStatus is not a valid value, so the first status
	// always reads as a transition.
	lastConfigGetStatus types.ConfigGetStatus
	electionStopTimer   *time.Timer
	statusServer        *http.Server
	statusServerWG      sync.WaitGroup
	getKubePodsError    GetKubePodsError
	drainOverrideTimer  *time.Timer

	// statusServer serves /status and /app/ to peers on the cluster IP,
	// over TLS and authenticated with clusterStatusCreds. localStatusServer
	// serves the App-Tracker to local clients such as edgeview.
	localStatusServer  *http.Server
	clusterStatusCreds atomic.Pointer[clusterStatusCreds]

	// Config Properties for Drain
	drainTimeout                       time.Duration
	drainSkipK8sAPINotReachableTimeout time.Duration
	configInterval                     time.Duration
	clusterWideDetectWindowMultiple    int
	drainQuorumWaitTimeout             time.Duration

	// Block 'uncordon' after running it once at boot-up
	onBootUncordonCheckComplete bool
	// The boot trigger event, recorded when it happens; deschedulerPending
	// decides when to act on it. A zero deschedulerBootWindowEnd means
	// kubernetes is not ready yet.
	triggeredSinceBoot       bool
	deschedulerBootWindowEnd time.Time
	deschedulePendingLogged  time.Time
	// placementReadySince is when this node last became ready to receive
	// apps, lastPlacementRun when it last pulled back the apps designated
	// to it (see restorePlacement), and placementRuns how many periodic
	// runs in a row did so (see placementRetryInterval).
	placementReadySince time.Time
	lastPlacementRun    time.Time
	placementRuns       int

	// kubeAlive caches the last apiserver liveness probe, with the time it
	// was taken, so the per-tick collectors can be skipped while the
	// apiserver cannot serve rather than each one discovering it again.
	kubeAlive        bool
	kubeAliveChecked time.Time
	kubeAliveLogged  bool

	receivedENCC bool

	// longhornDiskReservedErr / longhornDiskReservedErrLogged throttle the error
	// logging in applyLonghornDiskReserved. That reconcile has no success latch,
	// so a persistent failure would otherwise log identically every
	// kubeCfgInterval for as long as it lasts.
	longhornDiskReservedErr       string
	longhornDiskReservedErrLogged time.Time
	// longhornSnapshotSet is true once the desired recurring snapshot interval has been applied
	longhornSnapshotSet bool
	// longhornDrainPolicySet is true once the desired node-drain-policy has been applied
	longhornDrainPolicySet bool

	// Stuck-Pending-VMI detector state (keyed by app UUID string).
	// vmiPendingSince: first time we observed a Pending VMI with a Running
	// virt-launcher on this node; cleared when the VMI leaves Pending.
	// vmiDeleteCount: consecutive FastDeleteVmi attempts; reset on Running.
	// vmiDeleteSuppressUntil: while in the past-or-nowm window, checkAppsStatus
	// pins StatusRunning=true so zedmanager does not flip Activate to false.
	vmiPendingSince        map[string]time.Time
	vmiDeleteCount         map[string]int
	vmiDeleteSuppressUntil map[string]time.Time
	// vmiFailoverSuppressUntil: set by checkAppsFailover when a failover is
	// active on this node; checkStuckPendingVMI skips force-delete while the
	// window is live, preventing a false-positive delete of a new VMI that is
	// legitimately Pending during failover start-up.
	vmiFailoverSuppressUntil map[string]time.Time
	// Stuck-volume-mount detector state (node-scoped). stuckMountRecoverCount
	// counts recovery attempts within the current wedge episode (reset when a
	// tick observes no wedged pod); stuckMountSuppressUntil is the cooldown
	// after an attempt so the detector cannot thrash a kubelet restart.
	stuckMountRecoverCount  int
	stuckMountSuppressUntil time.Time
	// stuckMountUnwantedCount is the last-logged number of attached-but-unmounted
	// volumes no app config references, so that persistent condition is reported
	// on change instead of on every tick.
	stuckMountUnwantedCount int
	// lbConfigError is set by resolveLBInterfaces when an LB CIDR from the
	// controller overlaps with a management port IP. When set, the offending
	// entry is omitted from EdgeNodeClusterStatus.LBInterfaces and the error
	// is surfaced to the controller via KubeLBPoolStatus.Error.
	lbConfigError types.ErrorDescription
	// lbConflictError caches the last result of checkLBCIDRConflict (non-bootstrap
	// path) so the ErrorTime is preserved across DNS updates for the same persistent
	// conflict, avoiding spurious pubsub publishes (pubsub uses deep equality).
	// Also used by collectLBPoolStatus to surface per-node conflicts on non-bootstrap nodes.
	lbConflictError types.ErrorDescription

	// bootImgMigrator advances the one-shot state machine that patches existing
	// VMIRSes from versioned eve-external-boot-image tags to :latest after a
	// baseOS upgrade.  Zero value starts in the WaitReady state.
	bootImgMigrator bootImgMigrator
}

func inlineUsage() int {
	log.Errorf("Usage: zedkube %s <node> <component> <status> <DestinationKubeUpdateVersion> <error>", inlineCmdKubeClusterUpdateStatus)
	log.Errorf("Usage: zedkube %s <unreachable node name> <app domain name>", inlineCmdVmiDetach)
	return 1
}

func runCommand(ps *pubsub.PubSub, command string, args []string) int {
	if args == nil {
		return inlineUsage()
	}
	switch command {
	case inlineCmdKubeClusterUpdateStatus:
		if args == nil {
			return inlineUsage()
		}
		node := args[0]
		comp := types.KubeCompFromStr(args[1])
		status := types.KubeCompUpdateStatusFromStr(args[2])

		destKubeVersion := uint32(0)
		val, err := strconv.ParseInt(args[3], 10, 32)
		if err != nil {
			log.Errorf("zedkube %s unable to parse dest_version:%s err:%v", inlineCmdKubeClusterUpdateStatus, args[3], err)
			return 1
		}
		destKubeVersion = uint32(val)

		errorStr := ""
		if len(args) == 5 {
			errorStr = args[4]
		}

		pubKubeClusterUpdateStatus, err := ps.NewPublication(
			pubsub.PublicationOptions{
				AgentName:  "zedagent",
				TopicType:  types.KubeClusterUpdateStatus{},
				Persistent: true,
			})
		if err != nil {
			log.Fatal(err)
			return 2
		}
		if (comp == types.CompUnknown) && (status == types.CompStatusUnknown) {
			if _, err := pubKubeClusterUpdateStatus.Get("global"); err == nil {
				pubKubeClusterUpdateStatus.Unpublish("global")
			}
		} else {
			upStatusObj := types.KubeClusterUpdateStatus{
				CurrentNode:                  node,
				Component:                    comp,
				Status:                       status,
				DestinationKubeUpdateVersion: destKubeVersion,
			}
			if status == types.CompStatusFailed {
				if errorStr == "" {
					errorStr = inlineCmdKubeClusterUpdateStatus + " " + strings.Join(args, " ")
				}
				upStatusObj.SetError(errorStr, time.Now())
			}
			pubKubeClusterUpdateStatus.Publish("global", upStatusObj)
		}
	case inlineCmdVmiDetach:
		if args == nil {
			return inlineUsage()
		}
		nodeName := args[0]
		appDomainName := args[1]

		file, _ := os.OpenFile("/persist/kubelog/detach.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		mw := io.MultiWriter(os.Stdout, file)
		logger := logrus.New()
		logger.SetOutput(mw)
		baseLogObj := base.NewSourceLogObject(logger, "zedkube_inline", os.Getpid())
		logObj := base.NewLogObject(baseLogObj, base.KubeAppFailover, "zedkube_inline", uuid.Nil, "detach-key")

		logObj.Noticef("zedkube inline %s node:%s appDomainName:%s", inlineCmdVmiDetach, nodeName, appDomainName)
		wdUpdateFunc := func() {

		}
		kubeapi.DetachOldWorkload(logObj, nodeName, appDomainName, wdUpdateFunc)
	default:
		log.Errorf("Unknown command %s", command)
		return 99
	}
	return 0
}

// Run - an zedkube run
func Run(ps *pubsub.PubSub, loggerArg *logrus.Logger, logArg *base.LogObject, arguments []string, baseDir string) int {
	logger = loggerArg
	log = logArg

	zedkubeCtx := zedkube{
		globalConfig:                       types.DefaultConfigItemValueMap(),
		drainSkipK8sAPINotReachableTimeout: time.Duration(time.Second * types.DefaultDrainSkipK8sAPINotReachableTimeoutSeconds),
		drainTimeout:                       time.Duration(time.Hour * types.DefaultDrainTimeoutHours),
		configInterval:                     time.Duration(types.DefaultConfigItemValueMap().GlobalValueInt(types.ConfigInterval)) * time.Second,
		clusterWideDetectWindowMultiple:    types.DefaultClusterWideDetectWindowMultiple,
		drainQuorumWaitTimeout:             time.Second * types.DefaultDrainQuorumWaitTimeoutSeconds,
		vmiPendingSince:                    make(map[string]time.Time),
		vmiDeleteCount:                     make(map[string]int),
		vmiDeleteSuppressUntil:             make(map[string]time.Time),
		vmiFailoverSuppressUntil:           make(map[string]time.Time),
		kubeAppNetTrigger:                  make(chan struct{}, 1),
	}

	// do we run a single command, or long-running service?
	// if any args defined, will run that single command and exit.
	// otherwise, will run the agent
	var (
		command string
		args    []string
	)
	if len(arguments) > 0 {
		command = arguments[0]
	}
	if len(arguments) > 1 {
		args = arguments[1:]
	}

	// if an explicit command was given, run that command and return, else run the agent
	if command != "" {
		return runCommand(ps, command, args)
	}

	agentbase.Init(&zedkubeCtx, logger, log, agentName,
		agentbase.WithPidFile(),
		agentbase.WithWatchdog(ps, warningTime, errorTime),
		agentbase.WithArguments(arguments))

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(stillRunningInterval)

	zedkubeCtx.appContainerLogger = agentlog.CustomLogInit(logrus.InfoLevel)

	// Get AppInstanceConfig from zedagent
	subAppInstanceConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.AppInstanceConfig{},
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleAppInstanceConfigCreate,
		ModifyHandler: handleAppInstanceConfigModify,
		DeleteHandler: handleAppInstanceConfigDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subAppInstanceConfig = subAppInstanceConfig
	subAppInstanceConfig.Activate()

	// Get NetworkInstanceStatus from zedrouter so we can provision one
	// NetworkAttachmentDefinition per NI ("ni-<uuid>" in the eve-kube-app
	// namespace). Directly-deployed Kubernetes workloads reference it
	// cross-namespace to attach to an existing EVE Network Instance.
	subNetworkInstanceStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedrouter",
		MyAgentName:   agentName,
		TopicImpl:     types.NetworkInstanceStatus{},
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleNetworkInstanceStatusCreate,
		ModifyHandler: handleNetworkInstanceStatusModify,
		DeleteHandler: handleNetworkInstanceStatusDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subNetworkInstanceStatus = subNetworkInstanceStatus
	subNetworkInstanceStatus.Activate()

	// Get zedrouter-authoritative MAC/IP allocations for directly-deployed
	// Kubernetes workloads. No event handlers are needed: ProcessChange keeps
	// the subscription snapshot current and the bounded native-app timer
	// reconciles that snapshot into per-NI ConfigMaps and CoreDNS.
	subAppNetworkStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedrouter",
		MyAgentName: agentName,
		TopicImpl:   types.AppNetworkStatus{},
		Activate:    false,
		Ctx:         &zedkubeCtx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subAppNetworkStatus = subAppNetworkStatus
	subAppNetworkStatus.Activate()

	// Look for controller certs which will be used for decryption.
	subControllerCert, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedagent",
		MyAgentName: agentName,
		TopicImpl:   types.ControllerCert{},
		Persistent:  false,
		Activate:    true,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subControllerCert = subControllerCert

	// Look for edge node certs which will be used for decryption
	subEdgeNodeCert, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "tpmmgr",
		MyAgentName: agentName,
		TopicImpl:   types.EdgeNodeCert{},
		Persistent:  true,
		Activate:    true,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subEdgeNodeCert = subEdgeNodeCert

	pubCipherBlockStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.CipherBlockStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubCipherBlockStatus = pubCipherBlockStatus
	pubCipherBlockStatus.ClearRestarted()

	pubEdgeNodeClusterStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.EdgeNodeClusterStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubEdgeNodeClusterStatus = pubEdgeNodeClusterStatus

	pubENClusterAppStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.ENClusterAppStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubENClusterAppStatus = pubENClusterAppStatus

	pubKubeClusterInfo, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.KubeClusterInfo{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubKubeClusterInfo = pubKubeClusterInfo

	pubKubeNodeInfo, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.KubeNodeInfo{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubKubeNodeInfo = pubKubeNodeInfo

	pubKubeUserServices, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.KubeUserServices{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubKubeUserServices = pubKubeUserServices

	pubLeaderElectInfo, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.KubeLeaderElectInfo{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubLeaderElectInfo = pubLeaderElectInfo

	pubKubeConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName:  agentName,
		TopicType:  types.KubeConfig{},
		Persistent: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubKubeConfig = pubKubeConfig

	// AppNetworkConfig synthesized for directly-deployed Kubernetes workloads, consumed by
	// zedrouter (subKubeAppNetworkConfig) through its normal app-network pipeline.
	pubKubeAppNetworkConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.AppNetworkConfig{},
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubKubeAppNetworkConfig = pubKubeAppNetworkConfig

	// Look for global config such as log levels
	subGlobalConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.ConfigItemValueMap{},
		Persistent:    false,
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleGlobalConfigCreate,
		ModifyHandler: handleGlobalConfigModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subGlobalConfig = subGlobalConfig
	subGlobalConfig.Activate()

	// Watch DNS to learn if the Cluster Interface and Cluster Prefix is ready to use
	subDeviceNetworkStatus, err := ps.NewSubscription(
		pubsub.SubscriptionOptions{
			AgentName:     "nim",
			MyAgentName:   agentName,
			TopicImpl:     types.DeviceNetworkStatus{},
			Activate:      false,
			Ctx:           &zedkubeCtx,
			CreateHandler: handleDNSCreate,
			ModifyHandler: handleDNSModify,
			WarningTime:   warningTime,
			ErrorTime:     errorTime,
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subDeviceNetworkStatus = subDeviceNetworkStatus
	subDeviceNetworkStatus.Activate()

	zedkubeCtx.cipherMetrics = cipher.NewAgentMetrics(agentName)
	pubCipherMetrics, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.CipherMetrics{},
		})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.pubCipherMetrics = pubCipherMetrics

	// start the leader elections. The stats election keeps the timings it
	// has always had: nothing waits on its handover, and a shorter lease
	// would only trade flap-resistance for latency it does not need.
	zedkubeCtx.statsElection = &leaderElection{
		name:           statsLeaseName,
		leaseDuration:  300 * time.Second,
		renewDeadline:  180 * time.Second,
		retryPeriod:    15 * time.Second,
		acquireTimeout: retryDelay,
		reEntryBase:    retryDelay,
		reEntryMax:     retryDelay,
		notifyCh:       make(chan struct{}, 1),
	}
	// The stats election has no eligibility condition beyond wanting to run.
	zedkubeCtx.statsElection.eligible.Store(true)

	// eve-app-op needs a handover fast enough that the outage threshold, not
	// the lease, decides when a backup may act: at the stats election's 300s
	// a peer could not acquire for five minutes after the holder died, which
	// would dominate any threshold worth configuring. Re-entry backs off
	// from one retry period rather than sitting out a flat five minutes,
	// because when the designated node is down the only eligible survivor
	// staying out of the election is a feature outage.
	zedkubeCtx.appOpElection = &leaderElection{
		name:           appOpLeaseName,
		leaseDuration:  60 * time.Second,
		renewDeadline:  45 * time.Second,
		retryPeriod:    10 * time.Second,
		acquireTimeout: 90 * time.Second,
		reEntryBase:    10 * time.Second,
		reEntryMax:     60 * time.Second,
		notifyCh:       make(chan struct{}, 1),
	}
	// Eligibility starts false and is decided once this node's UUID and the
	// cluster config are both known; see updateAppOpEligibility.
	zedkubeCtx.elections = []*leaderElection{
		zedkubeCtx.statsElection, zedkubeCtx.appOpElection,
	}
	for _, election := range zedkubeCtx.elections {
		go zedkubeCtx.handleLeaderElection(election)
	}

	//
	// NodeDrainRequest subscriber and NodeDrainStatus publisher
	//
	// Sub the request
	zedkubeCtx.subNodeDrainRequestZA, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleNodeDrainRequestCreate,
		ModifyHandler: handleNodeDrainRequestModify,
		DeleteHandler: handleNodeDrainRequestDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     kubeapi.NodeDrainRequest{},
		Ctx:           &zedkubeCtx,
	})
	if err != nil {
		log.Fatal(err)
	}
	kubeapi.CleanupDrainStatusOverride(log)
	zedkubeCtx.subNodeDrainRequestZA.Activate()

	// Sub the request
	zedkubeCtx.subNodeDrainRequestBoM, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleNodeDrainRequestCreate,
		ModifyHandler: handleNodeDrainRequestModify,
		DeleteHandler: handleNodeDrainRequestDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "baseosmgr",
		MyAgentName:   agentName,
		TopicImpl:     kubeapi.NodeDrainRequest{},
		Ctx:           &zedkubeCtx,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subNodeDrainRequestBoM.Activate()

	//Pub the status
	zedkubeCtx.pubNodeDrainStatus, err = ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: kubeapi.NodeDrainStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}

	zedkubeCtx.drainOverrideTimer = time.NewTimer(5 * time.Minute)
	zedkubeCtx.drainOverrideTimer.Stop()
	// Until we hear otherwise that we are in a cluster
	publishNodeDrainStatus(&zedkubeCtx, kubeapi.NOTSUPPORTED)
	// EdgeNodeClusterConfig create needs to publish NodeDrainStatus, so wait to activate it.

	// EdgeNodeClusterConfig subscription
	subEdgeNodeClusterConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.EdgeNodeClusterConfig{},
		Persistent:    false,
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleEdgeNodeClusterConfigCreate,
		ModifyHandler: handleEdgeNodeClusterConfigModify,
		DeleteHandler: handleEdgeNodeClusterConfigDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subEdgeNodeClusterConfig = subEdgeNodeClusterConfig
	subEdgeNodeClusterConfig.Activate()

	// Wait for zedagent to provide a (possibly empty) EdgeNodeClusterConfig
	for !zedkubeCtx.receivedENCC {
		log.Noticef("Waiting for EdgeNodeClusterConfig")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case change := <-subEdgeNodeClusterConfig.MsgChan():
			subEdgeNodeClusterConfig.ProcessChange(change)

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Noticef("Got EdgeNodeClusterConfig")

	// The Kubernetes node name and node UUID are derived from EdgeNodeInfo, which
	// is static for the lifetime of a boot; resolve it once up front.
	enInfo, err := wait.WaitForEdgeNodeInfo(ps, log, agentName, warningTime, errorTime, 0)
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.nodeName = wait.NodeNameFromDeviceName(enInfo.DeviceName)
	zedkubeCtx.nodeuuid = enInfo.DeviceID.String()
	log.Noticef("zedkube run: got nodeName %s nodeuuid %s",
		zedkubeCtx.nodeName, zedkubeCtx.nodeuuid)
	// Low-latency trigger for reconcileKubeAppNetworks/reconcileKubeAppDNS: the
	// kubeAppNetInterval timer below remains only as a backstop (see kubeappnetwatch.go).
	zedkubeCtx.watchKubeAppWorkloads()
	// The first EdgeNodeClusterConfig was processed above, before this UUID
	// was known, so eve-app-op eligibility could not be decided then.
	zedkubeCtx.updateAppOpEligibility()
	// Re-enable the local node and apply the longhorn disk reservation now that
	// our identity is known.
	if !zedkubeCtx.onBootUncordonCheckComplete {
		go nodeOnBootHealthStatusWatcher(&zedkubeCtx)
	}
	zedkubeCtx.applyLonghornDiskReserved()

	// Wait for the certs needed to decrypt the cluster token and for other
	// operations. We wait after ENCC so we can gate specifically on the ECDH cert required
	// for decryption, rather than accepting any controller cert.
	needECDHCert := zedkubeCtx.clusterConfig.CipherToken.IsCipher &&
		zedkubeCtx.clusterConfig.CipherToken.CipherContext != nil
	var edgenodeCertInitialized bool
	ecdhCertInitialized := !needECDHCert
	for !edgenodeCertInitialized || !ecdhCertInitialized {
		log.Noticef("zedkube run: waiting for edgenode cert (initialized=%t), "+
			"ecdh cert (initialized=%t)",
			edgenodeCertInitialized, ecdhCertInitialized)
		select {
		case change := <-subControllerCert.MsgChan():
			subControllerCert.ProcessChange(change)
			if needECDHCert {
				ecdhKey := zedkubeCtx.clusterConfig.CipherToken.CipherContext.ControllerCertKey()
				if val, _ := subControllerCert.Get(ecdhKey); val != nil {
					ecdhCertInitialized = true
				}
			}

		case change := <-subEdgeNodeCert.MsgChan():
			subEdgeNodeCert.ProcessChange(change)
			if len(subEdgeNodeCert.GetAll()) > 0 {
				edgenodeCertInitialized = true
			}

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Noticef("zedkube run: edgenode certs and cluster token ECDH cert are ready")
	// Re-publish cluster status now that certs are available for decryption.
	// applyClusterConfig already published once (when ENCC arrived) but decryption
	// may have failed then if the ECDH cert had not yet been received.
	if zedkubeCtx.clusterConfig.ClusterInterface != "" {
		zedkubeCtx.publishKubeConfigStatus()
	}

	if _, err := kubeapi.GetKubeConfig(); err != nil {
		log.Errorf("zedkube: GetKubeConfig %v", err)
	} else {
		log.Noticef("zedkube: running")
	}

	// subscribe to zedagent status events, for controller connection status
	subZedAgentStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.ZedAgentStatus{},
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleZedAgentStatusCreate,
		ModifyHandler: handleZedAgentStatusModify,
		DeleteHandler: handleZedAgentStatusDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subZedAgentStatus = subZedAgentStatus
	subZedAgentStatus.Activate()

	// Subscribe to AssignableAdapters from domainmgr so we can keep the
	// sriov-network-device-plugin ConfigMap aligned with the live SR-IOV
	// inventory.  See pkg/pillar/cmd/zedkube/sriov_devplugin.go.
	subAssignableAdapters, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "domainmgr",
		MyAgentName:   agentName,
		TopicImpl:     types.AssignableAdapters{},
		Activate:      false,
		Ctx:           &zedkubeCtx,
		CreateHandler: handleAssignableAdaptersCreate,
		ModifyHandler: handleAssignableAdaptersModify,
		DeleteHandler: handleAssignableAdaptersDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	zedkubeCtx.subAssignableAdapters = subAssignableAdapters
	subAssignableAdapters.Activate()

	zedkubeCtx.kubeComponentsGate, err = kubeapi.NewKubeComponentsGate(ps, agentName)
	if err != nil {
		log.Fatal(err)
	}

	err = kubeapi.WaitForKubernetes(agentName, ps, stillRunning, zedkubeCtx.nodeName,
		kubeapi.WaitForKubernetesOptions{},
		// Make sure we keep ClusterIPIsReady up to date while we wait
		// for Kubernetes to come up.
		pubsub.WatchAndProcessSubChanges(subEdgeNodeClusterConfig),
		pubsub.WatchAndProcessSubChanges(subDeviceNetworkStatus))
	if err != nil {
		log.Errorf("zedkube: WaitForKubenetes %v", err)
	}

	// Kubernetes is up, so the boot event may fire from here until the
	// window closes. The app-status tick decides when, which keeps this
	// independent of whether the operator's config has arrived yet.
	// nodeName is guaranteed set — WaitForEdgeNodeInfo completed before
	// WaitForKubernetes.
	zedkubeCtx.deschedulerBootWindowEnd = time.Now().Add(deschedulerBootWindow)

	err = zedkubeCtx.initKubePrefixes()
	if err != nil { // should never happen
		log.Fatalf("zedkube: initKubePrefixes %v", err)
	}
	// Three separate periodic timers replace the former single appLogTimer.
	// Each branch touches the watchdog between its blocking calls, so no
	// stretch between two StillRunning calls covers more than two of them and
	// cannot exceed ~2*kubeAPITimeout (60s) — well within errorTime (3 min).
	appLogTimer := time.NewTimer(logcollectInterval * time.Second)
	appStatusTimer := time.NewTimer(logcollectInterval * time.Second)
	kubeStatsTimer := time.NewTimer(kubeStatsInterval * time.Second)
	kubeCfgTimer := time.NewTimer(kubeCfgInterval * time.Second)
	pruneStaleMasterTimer := time.NewTimer(pruneStaleMasterRetryInterval * time.Second)
	kubeAppNetTimer := time.NewTimer(kubeAppNetInterval * time.Second)

	zedkubeWdUpdate := func() {
		ps.StillRunning(agentName, warningTime, errorTime)
	}

	log.Notice("zedkube online")

	// Tracks the stats-leadership edge so the per-NI NAD sweep runs once on
	// leader->true, covering NIs whose status was processed before the lease was won.
	nadWasLeader := false

	// kubeAppNetDebounceC is armed by a kubeAppNetTrigger signal (see
	// watchKubeAppWorkloads) and fires once after kubeAppNetDebounce, coalescing a burst
	// of Pod/ReplicaSet events into a single reconcile. nil (blocks forever in the select
	// below) until armed, the standard pattern for an optional timer case.
	var kubeAppNetDebounceC <-chan time.Time

	for {
		select {
		case change := <-subDeviceNetworkStatus.MsgChan():
			subDeviceNetworkStatus.ProcessChange(change)

		case change := <-subAppInstanceConfig.MsgChan():
			subAppInstanceConfig.ProcessChange(change)

		case change := <-subNetworkInstanceStatus.MsgChan():
			subNetworkInstanceStatus.ProcessChange(change)

		case change := <-subAppNetworkStatus.MsgChan():
			subAppNetworkStatus.ProcessChange(change)

		case change := <-subAssignableAdapters.MsgChan():
			subAssignableAdapters.ProcessChange(change)

		// Timer 1: app log streaming only.
		// collectAppLogs() returns early on stream timeout so this branch
		// is bounded by a single kubeAPITimeout, not N*kubeAPITimeout.
		case <-appLogTimer.C:
			if zedkubeCtx.kubernetesAlive() {
				zedkubeCtx.collectAppLogs()
				zedkubeWdUpdate()
			}
			appLogTimer = time.NewTimer(logcollectInterval * time.Second)

		// Timer 2: failover detection and per-app cluster status.
		// zedkubeWdUpdate between the calls resets the watchdog budget so each
		// function gets its own kubeAPITimeout window. checkStuckVolumeMount
		// needs its own because a recovery attempt adds the supervisor-socket
		// handshake on top of its pod LIST.
		case <-appStatusTimer.C:
			if zedkubeCtx.kubernetesAlive() {
				zedkubeCtx.checkAppsFailover(zedkubeWdUpdate)
				// A launcher can sit Pending, waiting on its volume mount,
				// while kube-init rolls the CSI plugin or an instance
				// manager; that is not stuck, and the mount recovery's
				// k3s restart would restart kube-init's pass.
				if zedkubeCtx.kubeComponentsGate.Ready() {
					zedkubeCtx.checkStuckPendingVMI()
					zedkubeWdUpdate()
					zedkubeCtx.checkStuckVolumeMount()
				}
				zedkubeWdUpdate()
				zedkubeCtx.checkAppsStatus()
				zedkubeCtx.reconcileVMIRSAffinity(zedkubeWdUpdate)
				zedkubeCtx.runDeschedulerIfPending(zedkubeWdUpdate)
				zedkubeWdUpdate()
				zedkubeCtx.publishNodeHealth()
			} else {
				// The node cannot receive apps while kubernetes is down
				// here, so it has to settle again once it is back.
				zedkubeCtx.placementReadySince = time.Time{}
			}
			appStatusTimer = time.NewTimer(logcollectInterval * time.Second)

		// Timer 3: cluster-wide stats and service health (leader-only, less frequent).
		// zedkubeWdUpdate between the two calls resets the watchdog budget.
		case <-kubeStatsTimer.C:
			if zedkubeCtx.kubernetesAlive() {
				zedkubeCtx.collectKubeStats()
				zedkubeWdUpdate()
				zedkubeCtx.collectKubeSvcs()
				// On the leader->true edge, ensure a NAD exists for every known NI
				// (handlers only fire for NIs that change after the lease is won).
				isLeader := zedkubeCtx.isStatsLeader()
				if isLeader && !nadWasLeader {
					zedkubeCtx.reconcileAllNINADs()
				}
				nadWasLeader = isLeader
			}
			kubeStatsTimer = time.NewTimer(kubeStatsInterval * time.Second)

		// Timer 4: cluster-wide component config application
		case <-kubeCfgTimer.C:
			if !zedkubeCtx.kubernetesAlive() {
				kubeCfgTimer = time.NewTimer(kubeCfgInterval * time.Second)
				break
			}
			zedkubeCtx.applyLonghornDiskReserved()
			zedkubeCtx.applyLonghornRecurringSnapshot()
			// Safety net for the SR-IOV device-plugin ConfigMap.  The primary
			// reconcile path is the AssignableAdapters subscription handler,
			// but if the very first event arrived before the kubeconfig was
			// written (k3s slower than zedkube at boot) and no AA modify has happened
			// since, we'd never recover.  Re-driving reconcile from the
			// pubsub snapshot every kubeCfgInterval guarantees eventual
			// consistency without needing a fresh AA event.
			if v, err := zedkubeCtx.subAssignableAdapters.Get("global"); err == nil {
				if aa, ok := v.(types.AssignableAdapters); ok {
					zedkubeCtx.reconcileSRIOVDevicePlugin(&aa)
				}
			}
			zedkubeCtx.applyLonghornNodeDrainPolicy()
			// Skip once migration is complete so we don't rebuild a kubevirt
			// client (and re-read kubeconfig) every tick for a no-op.
			if !zedkubeCtx.bootImgMigrator.isDone() {
				if virtClient, err := getVirtClient(); err != nil {
					log.Warnf("bootImgMigrate: get virtClient: %v", err)
				} else {
					zedkubeCtx.bootImgMigrator.step(zedkubeCtx.nodeName, kubeapi.EVEKubeNameSpace, virtClient)
				}
			}
			kubeCfgTimer = time.NewTimer(kubeCfgInterval * time.Second)

		// Timer 5: leader-only safety-net re-evaluation of the stale-master
		// sweep. pruneStaleMasterNodes is a no-op on followers and when
		// MasterNodeIDs is empty, so this branch is essentially free off the
		// leader. Recovers from transient kube-API failures during the
		// event-driven path and from the boot race where ENCC arrives
		// before this node wins the kube-stats lease: a sweep that could not
		// run is retried every tick (see pruneStaleMasterDue).
		case <-pruneStaleMasterTimer.C:
			if zedkubeCtx.kubernetesAlive() &&
				pruneStaleMasterDue(zedkubeCtx.pruneStaleMasterPending,
					zedkubeCtx.pruneStaleMasterLast, time.Now()) {
				zedkubeCtx.pruneStaleMasterNodes(&zedkubeCtx.clusterConfig)
			}
			pruneStaleMasterTimer = time.NewTimer(pruneStaleMasterRetryInterval * time.Second)

		// Timer 6: synthesize AppNetworkConfig for directly-deployed Kubernetes workloads
		// scheduled on this node (per-node, not leader-gated). Now just a backstop for
		// whatever the kubeAppNetTrigger watches below might miss (reconnect gap, a watch
		// that silently stopped, …); the two cases right after it are the primary,
		// low-latency path.
		case <-kubeAppNetTimer.C:
			zedkubeCtx.reconcileKubeAppNetworks()
			zedkubeWdUpdate()
			zedkubeCtx.reconcileKubeAppDNS()
			zedkubeWdUpdate()
			kubeAppNetTimer = time.NewTimer(kubeAppNetInterval * time.Second)

		case <-zedkubeCtx.kubeAppNetTrigger:
			kubeAppNetDebounceC = time.After(kubeAppNetDebounce)

		case <-kubeAppNetDebounceC:
			zedkubeCtx.reconcileKubeAppNetworks()
			zedkubeWdUpdate()
			zedkubeCtx.reconcileKubeAppDNS()
			zedkubeWdUpdate()
			kubeAppNetDebounceC = nil

		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case change := <-subEdgeNodeClusterConfig.MsgChan():
			subEdgeNodeClusterConfig.ProcessChange(change)

		case change := <-subControllerCert.MsgChan():
			subControllerCert.ProcessChange(change)
			// Additional controller cert updates
			zedkubeCtx.applyCertsChange("controller")

		case change := <-subEdgeNodeCert.MsgChan():
			subEdgeNodeCert.ProcessChange(change)
			// Additional edgenode cert updates
			zedkubeCtx.applyCertsChange("edgenode")

		case change := <-subZedAgentStatus.MsgChan():
			subZedAgentStatus.ProcessChange(change)

		case change := <-zedkubeCtx.subNodeDrainRequestZA.MsgChan():
			zedkubeCtx.subNodeDrainRequestZA.ProcessChange(change)

		case change := <-zedkubeCtx.subNodeDrainRequestBoM.MsgChan():
			zedkubeCtx.subNodeDrainRequestBoM.ProcessChange(change)

		case <-zedkubeCtx.drainOverrideTimer.C:
			zedkubeCtx.drainOverrideTimer.Reset(5 * time.Minute)
			override := kubeapi.GetDrainStatusOverride(log)
			if override != nil {
				publishNodeDrainPs(&zedkubeCtx, *override)
			}

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
}

func handleAppInstanceConfigCreate(ctxArg interface{}, key string,
	configArg interface{}) {
	z := ctxArg.(*zedkube)
	config := configArg.(types.AppInstanceConfig)

	log.Functionf("handleAppInstanceConfigCreate(%v) spec for %s",
		config.UUIDandVersion, config.DisplayName)

	err := z.checkIoAdapterEthernet(&config)
	log.Functionf("handleAppInstancConfigModify: genAISpec %v", err)
}

func handleAppInstanceConfigModify(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {
	z := ctxArg.(*zedkube)
	config := configArg.(types.AppInstanceConfig)
	oldconfig := oldConfigArg.(types.AppInstanceConfig)

	log.Functionf("handleAppInstancConfigModify(%v) spec for %s",
		config.UUIDandVersion, config.DisplayName)

	err := z.checkIoAdapterEthernet(&config)

	if oldconfig.RemoteConsole != config.RemoteConsole {
		log.Functionf("handleAppInstancConfigModify: RemoteConsole changed from %v to %v for app %s",
			oldconfig.RemoteConsole, config.RemoteConsole, config.DisplayName)
		go z.runAppVNC(&config)
	}
	log.Functionf("handleAppInstancConfigModify: genAISpec %v", err)
}

func handleAppInstanceConfigDelete(ctxArg interface{}, key string,
	configArg interface{}) {

	log.Functionf("handleAppInstanceConfigDelete(%s)", key)
	z := ctxArg.(*zedkube)
	config := configArg.(types.AppInstanceConfig)

	z.checkDelIoAdapterEthernet(&config)
	// A console left behind would block every other app's.
	releaseAppVNC(config.UUIDandVersion.UUID.String())
	log.Functionf("handleAppInstanceConfigDelete(%s) done", key)

	// remove the cluster app status publication
	pub := z.pubENClusterAppStatus
	stItmes := pub.GetAll()
	for _, st := range stItmes {
		aiStatus := st.(types.ENClusterAppStatus)
		if aiStatus.AppUUID == config.UUIDandVersion.UUID {
			z.pubENClusterAppStatus.Unpublish(config.UUIDandVersion.UUID.String())
			break
		}
	}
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

	z := ctxArg.(*zedkube)
	if key != "global" {
		log.Functionf("handleGlobalConfigImpl: ignoring %s", key)
		return
	}
	log.Functionf("handleGlobalConfigImpl for %s", key)
	gcp := agentlog.HandleGlobalConfig(log, z.subGlobalConfig, agentName,
		z.CLIParams().DebugOverride, z.Logger())
	if gcp != nil {
		currentConfigItemValueMap := z.globalConfig
		newConfigItemValueMap := gcp

		// Handle Drain Timeout Change
		newDrainTimeout := newConfigItemValueMap.GlobalValueInt(types.KubernetesDrainTimeout)
		existingDrainTimeout := currentConfigItemValueMap.GlobalValueInt(types.KubernetesDrainTimeout)
		if newDrainTimeout != 0 && newDrainTimeout != existingDrainTimeout {
			log.Functionf("handleGlobalConfigImpl: Updating drainTimeoutHours from %d to %d",
				existingDrainTimeout, newDrainTimeout)
			z.drainTimeout = time.Hour * time.Duration(newDrainTimeout)
		}

		//
		// Handle cases of kubernetes node unavailability
		//
		newDrainK8sAPINotReachableTimeout := newConfigItemValueMap.GlobalValueInt(types.DrainSkipK8sAPINotReachableTimeout)
		existingDrainK8sAPINotReachableTimeout := currentConfigItemValueMap.GlobalValueInt(types.DrainSkipK8sAPINotReachableTimeout)
		if newDrainK8sAPINotReachableTimeout != 0 && newDrainK8sAPINotReachableTimeout != existingDrainK8sAPINotReachableTimeout {
			log.Functionf("handleGlobalConfigImpl: Updating drainSkipK8sApiTimeout from %d to %d",
				existingDrainK8sAPINotReachableTimeout, newDrainK8sAPINotReachableTimeout)
			z.drainSkipK8sAPINotReachableTimeout = time.Second * time.Duration(newDrainK8sAPINotReachableTimeout)
		}

		// Handle ConfigInterval Change
		newConfigIntervalSec := newConfigItemValueMap.GlobalValueInt(types.ConfigInterval)
		existingConfigIntervalSec := currentConfigItemValueMap.GlobalValueInt(types.ConfigInterval)
		if newConfigIntervalSec != 0 && newConfigIntervalSec != existingConfigIntervalSec {
			log.Functionf("handleGlobalConfigImpl: Updating configInterval from %d to %d",
				existingConfigIntervalSec, newConfigIntervalSec)
			z.configInterval = time.Second * time.Duration(newConfigIntervalSec)
		}

		newMultiple := newConfigItemValueMap.GlobalValueInt(types.KubernetesDrainAllNodesConfigMultiple)
		existingMultiple := currentConfigItemValueMap.GlobalValueInt(types.KubernetesDrainAllNodesConfigMultiple)
		if newMultiple != 0 && newMultiple != existingMultiple {
			log.Functionf("handleGlobalConfigImpl: Updating clusterWideDetectWindowMultiple from %d to %d",
				existingMultiple, newMultiple)
			z.clusterWideDetectWindowMultiple = int(newMultiple)
		}

		newQuorumWait := newConfigItemValueMap.GlobalValueInt(types.KubernetesDrainQuorumWaitTimeout)
		existingQuorumWait := currentConfigItemValueMap.GlobalValueInt(types.KubernetesDrainQuorumWaitTimeout)
		if newQuorumWait != 0 && newQuorumWait != existingQuorumWait {
			log.Functionf("handleGlobalConfigImpl: Updating drainQuorumWaitTimeout from %d to %d",
				existingQuorumWait, newQuorumWait)
			z.drainQuorumWaitTimeout = time.Second * time.Duration(newQuorumWait)
		}

		handleK3sConfigOverrideChanged(currentConfigItemValueMap, newConfigItemValueMap)
		z.handleK3sVersionOverride(currentConfigItemValueMap, newConfigItemValueMap)

		newReservedGB := newConfigItemValueMap.GlobalValueInt(types.LonghornDiskReservedGB)
		existingReservedGB := currentConfigItemValueMap.GlobalValueInt(types.LonghornDiskReservedGB)
		if newReservedGB != existingReservedGB {
			// No latch to clear: applyLonghornDiskReserved below reconciles
			// against the new value, as does every kubeCfgTimer tick after it.
			log.Functionf("handleGlobalConfigImpl: LonghornDiskReservedGB changed %d -> %d",
				existingReservedGB, newReservedGB)
		}

		newSnapshotCron := newConfigItemValueMap.GlobalValueString(types.LonghornSnapshotCron)
		existingSnapshotCron := currentConfigItemValueMap.GlobalValueString(types.LonghornSnapshotCron)
		if newSnapshotCron != existingSnapshotCron {
			log.Functionf("handleGlobalConfigImpl: LonghornSnapshotCron changed %q -> %q",
				existingSnapshotCron, newSnapshotCron)
			z.longhornSnapshotSet = false
		}

		newDrainPolicy := newConfigItemValueMap.GlobalValueString(types.LonghornNodeDrainPolicy)
		existingDrainPolicy := currentConfigItemValueMap.GlobalValueString(types.LonghornNodeDrainPolicy)
		if newDrainPolicy != existingDrainPolicy {
			log.Functionf("handleGlobalConfigImpl: LonghornNodeDrainPolicy changed %q -> %q",
				existingDrainPolicy, newDrainPolicy)
			z.longhornDrainPolicySet = false
		}

		z.globalConfig = newConfigItemValueMap
		z.applyLonghornDiskReserved()

		z.handleVmiDescheduleEventsOverride(newConfigItemValueMap)

		z.applyLonghornRecurringSnapshot()
		z.applyLonghornNodeDrainPolicy()
	}
	log.Functionf("handleGlobalConfigImpl(%s): done", key)
}

// applyLonghornDiskReserved reconciles the per-disk reserved space on the local Longhorn
// node with storage.longhorn.disk.reserved.gigabytes.
//
// This runs on every kubeCfgTimer tick and deliberately keeps no "already applied" latch.
// Longhorn deletes and recreates the node object whenever this node leaves and rejoins the
// cluster, and the recreated object comes back carrying Longhorn's own default reservation
// (30% of the disk, per storage-reserved-percentage-for-default-disk). A latched apply
// would never notice, leaving the EVE value silently unenforced until zedbox restarts —
// and on a full disk that difference is what stops new replicas from being scheduled.
// Steady state costs one Get per interval; an Update is only issued on drift.
func (z *zedkube) applyLonghornDiskReserved() {
	if z.nodeName == "" {
		return
	}
	// The tie-breaker node holds no Longhorn replicas, so a disk reservation is
	// meaningless there and the Longhorn validating webhook rejects the update
	// anyway. Identify it from the controller's cluster config only — the node's
	// Longhorn Schedulable condition tracks the Kubernetes cordon, which every
	// node passes through at boot until nodeOnBootHealthStatusWatcher uncordons
	// it, and during every drain.
	if z.clusterConfig.IsTieBreakerNode(z.nodeuuid) {
		return
	}
	reservedGB := z.globalConfig.GlobalValueInt(types.LonghornDiskReservedGB)
	if reservedGB == types.LonghornDiskReservedGBDisabled {
		// Operator disabled EVE's override; leave Longhorn's current value in place.
		return
	}
	reservedBytes := int64(reservedGB) * 1024 * 1024 * 1024
	updated, err := kubeapi.SetLonghornNodeDiskReserved(z.nodeName, reservedBytes)
	if err != nil {
		z.logLonghornDiskReservedErr(err)
		return
	}
	z.longhornDiskReservedErr = ""
	if updated {
		log.Noticef("applyLonghornDiskReserved: set reserved space to %d GB on node %s",
			reservedGB, z.nodeName)
	}
}

// logLonghornDiskReservedErr logs a reconcile failure at Error the first time it is seen
// and then at most once per longhornDiskReservedErrRelogInterval while the same failure
// persists; repeats in between drop to Function level. Without this an unreachable kube
// API would emit one identical Error every kubeCfgInterval indefinitely, since
// applyLonghornDiskReserved never stops retrying.
func (z *zedkube) logLonghornDiskReservedErr(err error) {
	msg := err.Error()
	now := time.Now()
	if msg == z.longhornDiskReservedErr &&
		now.Sub(z.longhornDiskReservedErrLogged) < longhornDiskReservedErrRelogInterval {
		log.Functionf("applyLonghornDiskReserved: %v", err)
		return
	}
	z.longhornDiskReservedErr = msg
	z.longhornDiskReservedErrLogged = now
	log.Errorf("applyLonghornDiskReserved: %v", err)
}

// applyLonghornRecurringSnapshot creates or updates the Longhorn recurring snapshot job
// to match the configured interval. It is a no-op if the value has already been applied.
// Callers should retry periodically until longhornSnapshotSet is true.
func (z *zedkube) applyLonghornRecurringSnapshot() {
	if z.longhornSnapshotSet {
		return
	}
	cron := z.globalConfig.GlobalValueString(types.LonghornSnapshotCron)
	applied, err := kubeapi.SetLonghornRecurringSnapshot(cron)
	if err != nil {
		log.Errorf("applyLonghornRecurringSnapshot: %v", err)
		return
	}
	z.longhornSnapshotSet = applied
}

// applyLonghornNodeDrainPolicy sets the cluster-wide node-drain-policy Longhorn setting.
// It is a no-op if already applied. Callers should retry until longhornDrainPolicySet is true.
func (z *zedkube) applyLonghornNodeDrainPolicy() {
	if z.longhornDrainPolicySet {
		return
	}
	policy := z.globalConfig.GlobalValueString(types.LonghornNodeDrainPolicy)
	applied, err := kubeapi.SetLonghornNodeDrainPolicy(policy)
	if err != nil {
		log.Errorf("applyLonghornNodeDrainPolicy: %v", err)
		return
	}
	z.longhornDrainPolicySet = applied
}

func handleK3sConfigOverrideChanged(currentGcp *types.ConfigItemValueMap, newGcp *types.ConfigItemValueMap) {
	oldVal := currentGcp.GlobalValueString(types.K3sConfigOverride)
	newVal := newGcp.GlobalValueString(types.K3sConfigOverride)

	log.Functionf("%s old:%s new:%s", types.K3sConfigOverride, oldVal, newVal)

	err := WriteBase64Cfg(kubeapi.K3sConfigOverrideDir, kubeapi.K3sConfigOverrideFilename, newVal)
	if err != nil {
		log.Errorf("k3s override write failed:%v", err)
		return
	}
}

// WriteBase64Cfg - writes or removes a user defined base64 encoded config file
func WriteBase64Cfg(parentDir string, filename string, base64Config string) error {
	dstFilepath := filepath.Join(parentDir, filename)
	if len(base64Config) == 0 {
		if _, err := os.Stat(dstFilepath); os.IsNotExist(err) {
			return nil
		}
		// Remove config
		err := os.Remove(dstFilepath)
		if err != nil {
			return fmt.Errorf("Unable to delete %s: %v ", dstFilepath, err)
		}
		return nil
	}
	//Set config
	if _, err := os.Stat(parentDir); err != nil {
		return fmt.Errorf("zedkube k3s override config handling before parentdir:%s ready err:%v", parentDir, err)
	}
	decodedConfig, err := base64.StdEncoding.DecodeString(base64Config)
	if err != nil {
		return fmt.Errorf("failed to decode config: %v", err)
	}
	err = utils.WriteRename(dstFilepath, decodedConfig)
	if err != nil {
		return fmt.Errorf("config write error: %v", err)
	}
	return nil
}

func (z *zedkube) handleK3sVersionOverride(currentGcp *types.ConfigItemValueMap, newGcp *types.ConfigItemValueMap) {
	oldVal := currentGcp.GlobalValueString(types.K3sVersionOverride)
	newVal := newGcp.GlobalValueString(types.K3sVersionOverride)

	if newVal == oldVal {
		return
	}
	// If the field is empty we still publish that to the kube container.
	// kube Update_CheckNodeComponents() will check this structure and revert
	// the k3s version back to the baseos constant K3S_VERSION.
	kubeConfig := types.KubeConfig{}
	items := z.pubKubeConfig.GetAll()
	glbKubeConfig, ok := items["global"].(types.KubeConfig)
	if ok {
		kubeConfig = glbKubeConfig
	}
	kubeConfig.K3sVersion = newVal
	z.pubKubeConfig.Publish("global", kubeConfig)
	currentGcp.SetGlobalValueString(types.K3sVersionOverride, newVal)
}

func (z *zedkube) handleVmiDescheduleEventsOverride(newGcp *types.ConfigItemValueMap) {
	events := parseVmiDescheduleEvents(
		newGcp.GlobalValueString(types.KubernetesVmiDescheduleEvents))

	// Compare against the currently published value so the first call always
	// reconciles the zero-value initial publish regardless of the raw string diff.
	items := z.pubKubeConfig.GetAll()
	glbKubeConfig, ok := items["global"].(types.KubeConfig)
	if ok && glbKubeConfig.VmiDescheduleEvents == events {
		return
	}

	kubeConfig := types.KubeConfig{}
	if ok {
		kubeConfig = glbKubeConfig
	}
	kubeConfig.VmiDescheduleEvents = events
	z.pubKubeConfig.Publish("global", kubeConfig)
}

// parseVmiDescheduleEvents reads the comma-separated event tokens of
// KubernetesVmiDescheduleEvents. Unknown tokens are ignored.
func parseVmiDescheduleEvents(val string) types.VmiDescheduleConfig {
	var events types.VmiDescheduleConfig
	for _, token := range strings.Split(val, ",") {
		switch strings.TrimSpace(token) {
		case types.VmiDescheduleEventBoot:
			events.OnBoot = true
		case types.VmiDescheduleEventPeriodic:
			events.OnPeriodic = true
		}
	}
	return events
}

func handleEdgeNodeClusterConfigCreate(ctxArg interface{}, key string,
	configArg interface{}) {
	log.Functionf("handleEdgeNodeClusterConfigCreate: %s", key)
	handleEdgeNodeClusterConfigImpl(ctxArg, key, configArg, nil)
}

func handleEdgeNodeClusterConfigModify(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {
	log.Functionf("handleEdgeNodeClusterConfigModify: %s", key)
	handleEdgeNodeClusterConfigImpl(ctxArg, key, configArg, oldConfigArg)
}

func handleEdgeNodeClusterConfigImpl(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {

	var config, oldconfig types.EdgeNodeClusterConfig
	var oldConfigPtr *types.EdgeNodeClusterConfig
	config = configArg.(types.EdgeNodeClusterConfig)
	if oldConfigArg != nil {
		oldconfig = oldConfigArg.(types.EdgeNodeClusterConfig)
		oldConfigPtr = &oldconfig
	}

	z := ctxArg.(*zedkube)
	log.Functionf("handleEdgeNodeClusterConfigImpl for %s, config %+v, oldconfig %+v",
		key, config, oldconfig)

	if !config.Initialized {
		log.Noticef("handleEdgeNodeClusterConfigImpl received noise %+v",
			config)
		return
	}
	if config.Valid {
		z.applyClusterConfig(&config, oldConfigPtr)
		publishNodeDrainStatus(z, kubeapi.NOTREQUESTED)
	} else {
		// Delete
		z.applyClusterConfig(nil, oldConfigPtr)
		z.pubEdgeNodeClusterStatus.Unpublish("global")
		publishNodeDrainStatus(z, kubeapi.NOTSUPPORTED)
	}
	z.receivedENCC = true
}

func handleEdgeNodeClusterConfigDelete(ctxArg interface{}, key string,
	statusArg interface{}) {
	z := ctxArg.(*zedkube)
	log.Functionf("handleEdgeNodeClusterConfigDelete for %s", key)
	config := statusArg.(types.EdgeNodeClusterConfig)
	z.applyClusterConfig(nil, &config)
	z.pubEdgeNodeClusterStatus.Unpublish("global")
	publishNodeDrainStatus(z, kubeapi.NOTSUPPORTED)
}

// handle zedagent status events, for controller connectivity
func handleZedAgentStatusCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleZedAgentStatusImpl(ctxArg, key, statusArg)
}

func handleZedAgentStatusModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleZedAgentStatusImpl(ctxArg, key, statusArg)
}

func handleZedAgentStatusImpl(ctxArg interface{}, key string,
	statusArg interface{}) {

	z := ctxArg.(*zedkube)
	status := statusArg.(types.ZedAgentStatus)
	z.handleControllerStatusChange(&status)
	log.Functionf("handleZedAgentStatusImpl: for Leader status %v, done", status)
}

func handleZedAgentStatusDelete(ctxArg interface{}, key string,
	statusArg interface{}) {
	// do nothing
	log.Functionf("handleZedAgentStatusDelete(%s) done", key)
}

// It may be a while until the node is ready to be uncordoned
// so we'll keep trying until it is
func nodeOnBootHealthStatusWatcher(z *zedkube) {
	// Assume we're cordoned until we know otherwise
	cordoned := true

	// Loop until it is uncordoned once to allow for later
	// cordon operations to be successful
	for cordoned {
		time.Sleep(15 * time.Second)

		// Get the local kubernetes node health status
		node, err := getLocalNode(z.nodeuuid)
		if node == nil || err != nil {
			continue
		}

		// Handle Tie-breaker config, leave that node cordoned
		labelVal, exists := node.ObjectMeta.Labels[kubeapi.TieBreakerNodeLbl]
		if exists && (labelVal == kubeapi.TieBreakerNodeSet) {
			// Leave it cordoned, exit...
			return
		}

		// Is the node is ready?
		var ready = false
		for _, condition := range node.Status.Conditions {
			if condition.Type == "Ready" && condition.Status == "True" {
				ready = true
			}
		}
		if !ready {
			continue
		}

		cordoned, err = isNodeCordoned(z.nodeuuid)
		if err != nil {
			log.Errorf("zedkube can't read local node cordon state, err:%v", err)
			continue
		}

		if !cordoned {
			// Block this from running again this boot.
			z.onBootUncordonCheckComplete = true
		}

		if err = cordonNode(z.nodeuuid, false); err != nil {
			log.Errorf("zedkube Unable to uncordon local node: %v", err)
		}
	}
}

// kubeAlivePeriod is how long a liveness verdict is reused. A tick that
// skips its work is cheap to repeat, so this only has to keep the probe
// off the hot path.
const kubeAlivePeriod = 10 * time.Second

// kubernetesAlive reports whether the local apiserver can serve, caching
// the verdict for kubeAlivePeriod.
//
// The collectors on the periodic timers all talk to Kubernetes, and when
// it is down they do not fail quickly: client-go retries, and the calls
// share the select loop with the EdgeNodeClusterConfig subscription. A
// quorum recovery lands on that subscription, and it is asked for exactly
// when Kubernetes is down, so a stalled loop delays the one operation
// that would bring it back. Skipping work that cannot succeed keeps the
// loop responsive to config.
func (z *zedkube) kubernetesAlive() bool {
	if time.Since(z.kubeAliveChecked) < kubeAlivePeriod {
		return z.kubeAlive
	}
	first := z.kubeAliveChecked.IsZero()
	z.kubeAlive = kubeapi.APIServerReachable()
	z.kubeAliveChecked = time.Now()
	// Serving on the first probe is the normal start, not a recovery.
	if z.kubeAlive != z.kubeAliveLogged && !(first && z.kubeAlive) {
		if z.kubeAlive {
			log.Noticef("kubernetesAlive: apiserver is serving again")
		} else {
			log.Noticef("kubernetesAlive: apiserver is not serving, " +
				"skipping the periodic Kubernetes collectors")
		}
	}
	z.kubeAliveLogged = z.kubeAlive
	return z.kubeAlive
}
