// Copyright (c) 2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Process input in the form of a collection of VolumeConfig structs
// from zedmanager and baseosmgr. Publish the status as VolumeStatus

package volumemgr

import (
	"flag"
	"fmt"
	"sync"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/agentbase"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/cas"
	"github.com/lf-edge/eve/pkg/pillar/containerd"
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"github.com/lf-edge/eve/pkg/pillar/utils/wait"
	"github.com/lf-edge/eve/pkg/pillar/worker"
	"github.com/lf-edge/eve/pkg/pillar/zfs"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

const (
	agentName              = "volumemgr"
	runDirname             = "/run/" + agentName
	ciDirname              = runDirname + "/cloudinit"    // For cloud-init volumes
	volumeEncryptedDirName = types.VolumeEncryptedDirName // We store encrypted VM and OCI volumes here
	volumeClearDirName     = types.VolumeClearDirName     // We store un-encrypted VM and OCI volumes here
	// Time limits for event loop handlers
	errorTime     = 3 * time.Minute
	warningTime   = 40 * time.Second
	casClientType = "containerd"

	blankVolumeFormat = zconfig.Format_RAW // format of blank volume TODO: make configurable

	// clusterStorageWait bounds the second EVE-k startup wait, the one that
	// blocks until Longhorn and CDI can serve a volume. It is separate from the
	// readiness budget kubeapi applies ahead of it: by the time this wait starts
	// the node and Longhorn are already up, so what remains is mostly CDI
	// becoming available, and its images have been the slow half on a contended
	// link. 20 minutes was too tight for that on the topologies where the
	// Longhorn pull alone ran past it.
	clusterStorageWait = 30 * time.Minute
)

var (
	blobDownloadMaxRetries uint32 = 5 // Unless from GlobalConfig
	volumeFormat                  = make(map[string]zconfig.Format)
)

type volumemgrContext struct {
	agentbase.AgentBase
	ps                       *pubsub.PubSub
	subGlobalConfig          pubsub.Subscription
	subZedAgentStatus        pubsub.Subscription
	subKubeLeaderElectInfo   pubsub.Subscription
	subEdgeNodeClusterConfig pubsub.Subscription
	// subKubeNodeInfo is this node's local cache of every node's health,
	// published by its own zedkube. Backing nodeHealth, it is what lets
	// isCurrentlyBackupDNIDFunc decide without a live API call.
	subKubeNodeInfo pubsub.Subscription

	pubDownloaderConfig  pubsub.Publication
	subDownloaderStatus  pubsub.Subscription
	pubVerifyImageConfig pubsub.Publication
	subVerifyImageStatus pubsub.Subscription

	subResolveStatus        pubsub.Subscription
	pubResolveConfig        pubsub.Publication
	subContentTreeConfig    pubsub.Subscription
	pubContentTreeStatus    pubsub.Publication
	pubDeferredDelete       pubsub.Publication
	subVolumeConfig         pubsub.Subscription
	pubVolumeStatus         pubsub.Publication
	subVolumeRefConfig      pubsub.Subscription
	pubVolumeRefStatus      pubsub.Publication
	pubContentTreeToHash    pubsub.Publication
	pubBlobStatus           pubsub.Publication
	pubDiskMetric           pubsub.Publication
	pubAppDiskMetric        pubsub.Publication
	subDatastoreConfig      pubsub.Subscription
	subZVolStatus           pubsub.Subscription
	pubVolumeCreatePending  pubsub.Publication
	subVolumesSnapConfig    pubsub.Subscription
	pubVolumesSnapStatus    pubsub.Publication
	pubGuestFrozenStatus    pubsub.Publication
	subAppInstanceStatus    pubsub.Subscription
	pubVolumeMgrStatus      pubsub.Publication
	diskMetricsTickerHandle interface{}
	statusTickerHandle      interface{}
	gc                      *time.Ticker
	deferDelete             *time.Ticker

	worker worker.Worker // For background work
	// snapshotOpInFlight has the snapshot a worker is creating, rolling back
	// to or deleting for each app, or "" while a worker thaws the guest of
	// the app. Main loop only.
	snapshotOpInFlight map[uuid.UUID]string
	snapshotWorkCount  int
	// snapshotsWaiting are the snapshots whose action could not start yet.
	// Main loop only.
	snapshotsWaiting map[string]bool
	// snapshotDeletionRetries are the snapshots whose failed deletion is
	// being tried again. Main loop only.
	snapshotDeletionRetries map[string]bool
	// snapshotVolumesInFlight has the volumes that a worker has in use for
	// a snapshot, by volume key, with the snapshot. Main loop only.
	snapshotVolumesInFlight map[string]string
	// volumesAwaitingSnapshot are the volumes that are to be destroyed once
	// the worker is done with them. Main loop only.
	volumesAwaitingSnapshot map[string]bool
	// snapshotConfigsComplete is set once zedmanager has published a config
	// for every snapshot it wants to keep. Only then is a snapshot without a
	// config one to delete.
	snapshotConfigsComplete bool

	signalledRestartedStatus bool
	// pendingIngest tracks ContentTreeStatus keys for which a CAS ingest job
	// has been accepted by the worker pool but has not yet returned a result.
	// A content tree in LOADING without an entry here has lost its worker and
	// must be re-driven; see doUpdateContentTree. Only touched from the main
	// event loop goroutine.
	pendingIngest map[string]bool
	// inflightBlobIngests maps a blob sha256 to the ContentTreeStatus key of
	// the accepted-but-not-completed ingest job that will load it into the
	// CAS. Claims are made in AddWorkLoad and released when the job's result
	// is consumed; casIngestWorker loads exactly the blobs its job claimed,
	// so a blob shared by many content trees is ingested once instead of once
	// per tree. Only touched from the main event loop goroutine.
	inflightBlobIngests map[string]string

	verifierRestarted    bool // Wait for verifier to restart
	contentTreeRestarted bool // Wait to receive all contentTree after restart
	usingConfig          bool // From zedagent
	gcRunning            bool
	initGced             bool // Will be marked true after initObjects are garbage collected

	// storageState says whether app volumes can be created here; when they
	// cannot, storageUnmet carries the reason. Both are reported through
	// VolumeMgrStatus. The startup path writes them while
	// volumeMgrStatusTask reads them from another goroutine, so storageMu
	// must be held for either.
	storageMu     sync.Mutex
	storageState  types.StorageState
	storageUnmet  string
	statusTrigger chan struct{}
	// tieBreakerPending says why volume creation waits for the
	// tie-breaker config, empty when it does not.
	tieBreakerPending string

	globalConfig       *types.ConfigItemValueMap
	GCInitialized      bool
	vdiskGCTime        uint32 // In seconds; XXX delete when OldVolumeStatus is deleted
	deferContentDelete uint32 // In seconds
	// Common CAS client which can be used by multiple routines.
	// There is no shared data so its safe to be used by multiple goroutines
	casClient cas.CAS

	volumeConfigCreateDeferredMap map[string]*types.VolumeConfig

	// deferredProtectedBlobs and deferredProtectedImages cache the blob shas
	// and image references named by unexpired deferred-delete records, so the
	// per-blob/per-image GC guards are O(1) lookups rather than a scan of every
	// record. Rebuilt by refreshDeferredProtection whenever the pubDeferredDelete
	// set changes.
	deferredProtectedBlobs  map[string]bool
	deferredProtectedImages map[string]bool

	// volumeDeleteRetryCount tracks how many times a volume whose destroy
	// (PVC/Longhorn volume deletion) failed has been re-driven. Key is
	// VolumeStatus.Key(). Entries are added/incremented by
	// retryFailedVolumeDelete off the gc tick and cleared once the volume is
	// confirmed gone (or given up on after maxVolumeDeleteRetries).
	volumeDeleteRetryCount map[string]int

	// kvmCarryOrphanSince records when drainKvmCarriedVolumes first found each
	// carried-over EVE-kvm volume unclaimed by any VolumeStatus.
	kvmCarryOrphanSince map[string]time.Time

	persistType types.PersistType

	capabilities *types.Capabilities

	// cli options

	// EVE 'k' mode
	hvTypeKube bool
	// nodeName is this device's Kubernetes node name (EVE-k), derived from
	// EdgeNodeInfo.DeviceName; passed to the kubeapi readiness helpers instead of
	// relying on os.Hostname().
	nodeName string
	// kubeComponentsGate is nil off EVE-k.
	kubeComponentsGate *kubeapi.KubeComponentsGate

	// isAppOpLeader mirrors zedmanager's own field of the same name
	// (cmd/zedmanager/dnidbackup.go): this node's cached answer to whether
	// it holds the eve-app-op lease, updated from subKubeLeaderElectInfo.
	isAppOpLeader bool
	// isCurrentlyBackupDNIDFunc matches kubeapi.IsCurrentlyBackupDNID.
	// Held on the context, mirroring zedmanager's backupDNIDFunc, so the
	// gate can be decided in a test without a cluster.
	isCurrentlyBackupDNIDFunc backupDNIDFunc
	// scannedDiskMetrics holds, per group, the keys of the disk metrics the
	// last listing of the group found, so the next can unpublish what is gone.
	scannedDiskMetrics map[diskScanGroup]map[string]struct{}
}

func (ctxPtr *volumemgrContext) lookupVolumeStatusByUUID(id string) *types.VolumeStatus {
	sub := ctxPtr.pubVolumeStatus
	items := sub.GetAll()
	for _, st := range items {
		status := st.(types.VolumeStatus)
		if status.VolumeID.String() == id {
			return &status
		}
	}
	return nil
}

func (ctxPtr *volumemgrContext) GetCasClient() cas.CAS {
	return ctxPtr.casClient
}

// GetNodeName returns this device's Kubernetes node name (EVE-k), or "" off EVE-k.
func (ctxPtr *volumemgrContext) GetNodeName() string {
	return ctxPtr.nodeName
}

// IsTwoNodeHACluster reports whether this node belongs to a 2-physical-node cluster
// backed by a lightweight etcd-only witness. See VolumeMgr.IsTwoNodeHACluster.
func (ctxPtr *volumemgrContext) IsTwoNodeHACluster() bool {
	item, err := ctxPtr.subEdgeNodeClusterConfig.Get("global")
	if err != nil {
		return false
	}
	encc := item.(types.EdgeNodeClusterConfig)
	return encc.Valid && encc.WitnessIP != nil
}

// GetKubeComponentsGate returns the gate on kube-init's component update
// pass (EVE-k), or nil, which is always ready, off EVE-k.
func (ctxPtr *volumemgrContext) GetKubeComponentsGate() *kubeapi.KubeComponentsGate {
	return ctxPtr.kubeComponentsGate
}

// clusterConfig returns the cluster config zedagent published, empty
// when there is none.
func (ctxPtr *volumemgrContext) clusterConfig() types.EdgeNodeClusterConfig {
	item, err := ctxPtr.subEdgeNodeClusterConfig.Get("global")
	if err != nil {
		return types.EdgeNodeClusterConfig{}
	}
	return item.(types.EdgeNodeClusterConfig)
}

// AddAgentSpecificCLIFlags adds CLI options
func (ctxPtr *volumemgrContext) AddAgentSpecificCLIFlags(flagSet *flag.FlagSet) {
}

var logger *logrus.Logger
var log *base.LogObject

// Run - the main function invoked by zedbox
func Run(ps *pubsub.PubSub, loggerArg *logrus.Logger, logArg *base.LogObject, arguments []string, baseDir string) int {
	logger = loggerArg
	log = logArg

	// These settings can be overridden by GlobalConfig
	ctx := volumemgrContext{
		ps:                 ps,
		vdiskGCTime:        3600,
		deferContentDelete: 0,
		globalConfig:       types.DefaultConfigItemValueMap(),
		persistType:        persist.ReadPersistType(),
		hvTypeKube:         base.IsHVTypeKube(),
		// Only an EVE-k node has cluster storage to wait for; everywhere else
		// storage is usable as soon as volumemgr is up.
		storageState:              types.StorageStateReady,
		statusTrigger:             make(chan struct{}, 1),
		pendingIngest:             make(map[string]bool),
		inflightBlobIngests:       make(map[string]string),
		isCurrentlyBackupDNIDFunc: kubeapi.IsCurrentlyBackupDNID,
	}
	if ctx.hvTypeKube {
		ctx.storageState = types.StorageStateNotReady
		ctx.storageUnmet = storageWaitPending
	}
	agentbase.Init(&ctx, logger, log, agentName,
		agentbase.WithPidFile(),
		agentbase.WithBaseDir(baseDir),
		agentbase.WithArguments(arguments))

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(25 * time.Second)
	ps.StillRunning(agentName, warningTime, errorTime)

	// Wait until we have been onboarded aka know our own UUID, but we don't use the UUID
	_, err := wait.WaitForOnboarded(ps, log, agentName, warningTime, errorTime)
	if err != nil {
		log.Fatal(err)
	}
	log.Functionf("processed onboarded")

	// Look for global config such as log levels
	subGlobalConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.ConfigItemValueMap{},
		Persistent:    false,
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleGlobalConfigCreate,
		ModifyHandler: handleGlobalConfigModify,
		DeleteHandler: handleGlobalConfigDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subGlobalConfig = subGlobalConfig
	subGlobalConfig.Activate()

	// Pick up debug aka log level before we start real work
	for !ctx.GCInitialized {
		log.Functionf("waiting for GCInitialized")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)
		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Functionf("processed GlobalConfig")

	subEdgeNodeClusterConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedagent",
		MyAgentName: agentName,
		TopicImpl:   types.EdgeNodeClusterConfig{},
		Activate:    true,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subEdgeNodeClusterConfig = subEdgeNodeClusterConfig

	// Look for capabilities
	subCapabilities, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "domainmgr",
		MyAgentName:   agentName,
		TopicImpl:     types.Capabilities{},
		Activate:      true,
		Ctx:           &ctx,
		CreateHandler: handleCapabilitiesCreate,
		ModifyHandler: handleCapabilitiesModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}

	// wait for capabilities
	for ctx.capabilities == nil {
		log.Functionf("waiting for Capabilities")
		select {
		case change := <-subCapabilities.MsgChan():
			subCapabilities.ProcessChange(change)
		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	// we do not expect any changes in capabilities
	if err := subCapabilities.Close(); err != nil {
		log.Errorf("cannot close subCapabilities: %v", err)
	}
	log.Functionf("processed Capabilities")

	if err := wait.WaitForVault(ps, log, agentName, warningTime, errorTime); err != nil {
		log.Fatal(err)
	}
	log.Functionf("processed Vault Status")

	// On EVE-k, user containerd is started by pkg/kube cluster-init.sh, which
	// blocks until the Longhorn disk dir (/persist/vault/volumes) exists -- and
	// that dir is created by initializeDirs(). So it must be created before
	// WaitForUserContainerd below, otherwise volumemgr waits for containerd
	// while cluster-init waits for the dir (deadlock). The vault is unsealed at
	// this point, so MkdirAll under it is safe; the later call in the
	// persistType switch is idempotent and becomes a no-op.
	if ctx.hvTypeKube {
		initializeDirs()
	}

	if err := containerd.WaitForUserContainerd(ps, log, agentName, warningTime, errorTime); err != nil {
		log.Fatal(err)
	}
	log.Functionf("user containerd ready")

	// Start reporting VolumeMgrStatus before the EVE-k readiness wait below, so
	// a node stuck on that wait still says which gate is outstanding instead of
	// staying silent for as long as the wait runs.
	initStatusPublications(ps, &ctx)
	statusMax := float64(time.Duration(ctx.globalConfig.GlobalValueInt(
		types.DiskScanMetricInterval)) * time.Second)
	statusTicker := flextimer.NewRangeTicker(time.Duration(statusMax*0.3),
		time.Duration(statusMax))
	ctx.statusTickerHandle = statusTicker
	go volumeMgrStatusTask(&ctx, statusTicker)

	// wait for kubernetes up if in kube mode, if gets error, move on
	if ctx.hvTypeKube {
		log.Noticef("volumemgr run: wait for kubernetes")

		// Resolve ClusterType from EdgeNodeClusterConfig before entering the
		// kubernetes readiness wait. By this point vault and containerd are
		// already up, so zedagent will have published EdgeNodeClusterConfig.
		// ctx.subEdgeNodeClusterConfig was already created and activated above,
		// before subCapabilities; just wait here for its first delivery.
		var encc types.EdgeNodeClusterConfig
		enccTimeout := time.NewTimer(60 * time.Second)
	enccWait:
		for {
			select {
			case change := <-ctx.subEdgeNodeClusterConfig.MsgChan():
				ctx.subEdgeNodeClusterConfig.ProcessChange(change)
				if item, err := ctx.subEdgeNodeClusterConfig.Get("global"); err == nil {
					encc = item.(types.EdgeNodeClusterConfig)
					if encc.Initialized {
						break enccWait
					}
				}
			case <-enccTimeout.C:
				log.Warnf("volumemgr: timeout waiting for EdgeNodeClusterConfig")
				break enccWait
			case <-stillRunning.C:
				ps.StillRunning(agentName, warningTime, errorTime)
			}
		}
		enccTimeout.Stop()

		// Resolve this node's Kubernetes node name from EdgeNodeInfo.DeviceName,
		// used by the kubeapi readiness helpers instead of os.Hostname(). Proceed
		// with an empty name on timeout; the readiness gate simply stays deferred.
		nodeName, err := wait.WaitForNodeName(ps, log, agentName,
			warningTime, errorTime, 60*time.Second)
		if err != nil {
			log.Warnf("volumemgr: %v", err)
		}
		ctx.nodeName = nodeName

		ctx.kubeComponentsGate, err = kubeapi.NewKubeComponentsGate(ps, agentName)
		if err != nil {
			log.Fatal(err)
		}

		// Assume single node: where kubevirt is running
		waitForLhFlag := true
		if encc.Valid && encc.ClusterType != types.ClusterTypeReplicatedStorage {
			waitForLhFlag = false
		}
		err = kubeapi.WaitForKubernetes(agentName, ps, stillRunning, ctx.nodeName,
			kubeapi.WaitForKubernetesOptions{
				WaitForLonghorn: waitForLhFlag,
				ComponentsGate:  ctx.kubeComponentsGate,
			})
		if err != nil {
			log.Errorf("volumemgr run: wait for kubernetes error %v", err)
			ctx.setStorageReadiness(types.StorageStateNotReady, err.Error())
		} else {
			log.Noticef("volumemgr run: kubernetes node ready, longhorn ready")
		}

		// Then block until cluster storage (Longhorn + CDI) can actually serve a
		// volume, using the same readiness predicate the per-volume gate uses
		// (kubeapi.ClusterStorageReadyForVolumes via clusterStorageReady). Bounded
		// so a cluster that never converges cannot wedge volumemgr; any volume
		// requested afterwards still defers and retries through the gate.
		//
		// PROVISIONAL: this up-front wait and the per-volume defer/retry gate
		// deliberately coexist so we can observe how often the gate/retry fires
		// after this wait has passed. Once we decide whether the retry earns its
		// keep, drop one of the two so a volume is gated in a single place.
		//
		// A node Longhorn is kept off, such as a tie-breaker, never has ready
		// storage, so it does not wait. Asked again on every tick, so a
		// failed check or a tie-breaker label applied late still ends the
		// wait early. An error counts as Longhorn running here.
		var lastRunsErr string
		longhornRunsOnNode := func() bool {
			runs, err := kubeapi.LonghornRunsOnNode(ctx.nodeName)
			if err != nil {
				if err.Error() != lastRunsErr {
					log.Warnf("volumemgr run: cannot tell whether longhorn "+
						"runs on this node, waiting for cluster storage: %v", err)
				}
				lastRunsErr = err.Error()
				return true
			}
			lastRunsErr = ""
			return runs
		}
		longhornNode := longhornRunsOnNode()
		storageDeadline := time.NewTimer(clusterStorageWait)
		storageReady := false
	storageWait:
		for longhornNode {
			if clusterStorageReady(&ctx) {
				storageReady = true
				break
			}
			select {
			case <-storageDeadline.C:
				break storageWait
			case <-stillRunning.C:
				ps.StillRunning(agentName, warningTime, errorTime)
				longhornNode = longhornRunsOnNode()
				ps.StillRunning(agentName, warningTime, errorTime)
			}
		}
		storageDeadline.Stop()
		if storageReady {
			ctx.setStorageReadiness(types.StorageStateReady, "")
			log.Noticef("volumemgr run: cluster storage (longhorn+CDI) ready")
		} else if !longhornNode {
			ctx.setStorageReadiness(types.StorageStateNotHosted,
				"longhorn does not run on this node")
			log.Noticef("volumemgr run: longhorn does not run on this node; " +
				"not waiting for cluster storage")
		} else {
			_, unmet := ctx.storageReadiness()
			if unmet == "" || unmet == storageWaitPending {
				unmet = "cluster storage (longhorn+CDI) not ready"
			}
			ctx.setStorageReadiness(types.StorageStateNotReady, unmet)
			log.Warnf("volumemgr run: timeout waiting for cluster storage; " +
				"volumes will defer and retry")
		}
	}

	if ctx.persistType == types.PersistZFS {
		if isZvol, _ := zfs.IsDatasetTypeZvol(types.SealedDataset); isZvol {
			// This code is called only for EVE 'k' images
			initializeDirs()
			populateExistingVolumesFormatPVC(&ctx)
		} else {
			// create datasets for volumes
			initializeDatasets()
			// Iterate over volume datasets and prepares map of
			// volume's content format with the volume key
			populateExistingVolumesFormatDatasets(&ctx, types.VolumeEncryptedZFSDataset)
			populateExistingVolumesFormatDatasets(&ctx, types.VolumeClearZFSDataset)
		}
	} else {
		// create the directories
		initializeDirs()
	}
	// Iterate over volume directory and prepares map of
	// volume's content format with the volume key
	populateExistingVolumesFormatObjects(&ctx, volumeEncryptedDirName)
	populateExistingVolumesFormatObjects(&ctx, volumeClearDirName)

	// Create the background worker. Global config has already been received
	// at this point, so size the pool from it; later changes to the setting
	// are applied by handleGlobalConfigImpl without recreating the pool.
	poolSize := int(ctx.globalConfig.GlobalValueInt(types.VolumemgrWorkerPoolSize))
	if poolSize <= 0 {
		poolSize = types.DefaultVolumemgrWorkerPoolSize
	}
	ctx.worker = worker.NewPool(log, &ctx, poolSize, map[string]worker.Handler{
		workCreate:   {Request: volumeWorker, Response: processVolumeWorkResult},
		workIngest:   {Request: casIngestWorker, Response: processCasIngestWorkResult},
		workPrepare:  {Request: volumePrepareWorker, Response: processVolumePrepareResult},
		workSnapshot: {Request: snapshotWorker, Response: processSnapshotResult},
	})
	ctx.snapshotOpInFlight = make(map[uuid.UUID]string)
	ctx.snapshotsWaiting = make(map[string]bool)
	ctx.snapshotDeletionRetries = make(map[string]bool)
	ctx.snapshotVolumesInFlight = make(map[string]string)
	ctx.volumesAwaitingSnapshot = make(map[string]bool)

	// Set up our publications before the subscriptions so ctx is set
	pubDownloaderConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.DownloaderConfig{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubDownloaderConfig = pubDownloaderConfig

	pubVerifyImageConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.VerifyImageConfig{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVerifyImageConfig = pubVerifyImageConfig

	pubResolveConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.ResolveConfig{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubResolveConfig = pubResolveConfig

	pubVolumeRefStatus, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.VolumeRefStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVolumeRefStatus = pubVolumeRefStatus

	pubContentTreeToHash, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName:  agentName,
		Persistent: true,
		TopicType:  types.AppAndImageToHash{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubContentTreeToHash = pubContentTreeToHash

	// Persistent so a deferred content-tree delete survives a reboot (e.g. the
	// EVE-kvm->EVE-k boot-disk conversion); the boot-time GC keeps the listed
	// blobs/image until the deferral expires.
	pubDeferredDelete, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName:  agentName,
		Persistent: true,
		TopicType:  types.DeferredContentDeleteStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubDeferredDelete = pubDeferredDelete
	// Seed the protection cache from the records restored above, before any GC
	// path consults it at boot.
	refreshDeferredProtection(&ctx)

	pubBlobStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.BlobStatus{},
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubBlobStatus = pubBlobStatus

	pubAppDiskMetric, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.AppDiskMetric{},
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubAppDiskMetric = pubAppDiskMetric

	// Look for global config such as log levels
	subZedAgentStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.ZedAgentStatus{},
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleZedAgentStatusCreate,
		ModifyHandler: handleZedAgentStatusModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subZedAgentStatus = subZedAgentStatus
	subZedAgentStatus.Activate()

	// Look for DownloaderStatus from downloader
	subDownloaderStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "downloader",
		MyAgentName:   agentName,
		TopicImpl:     types.DownloaderStatus{},
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleDownloaderStatusCreate,
		ModifyHandler: handleDownloaderStatusModify,
		DeleteHandler: handleDownloaderStatusDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subDownloaderStatus = subDownloaderStatus
	subDownloaderStatus.Activate()

	// Look for VerifyImageStatus from verifier
	subVerifyImageStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:      "verifier",
		MyAgentName:    agentName,
		TopicImpl:      types.VerifyImageStatus{},
		Activate:       false,
		Ctx:            &ctx,
		CreateHandler:  handleVerifyImageStatusCreate,
		ModifyHandler:  handleVerifyImageStatusModify,
		DeleteHandler:  handleVerifyImageStatusDelete,
		RestartHandler: handleVerifierRestarted,
		WarningTime:    warningTime,
		ErrorTime:      errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subVerifyImageStatus = subVerifyImageStatus
	subVerifyImageStatus.Activate()

	// Look for ResolveStatus from downloader
	subResolveStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "downloader",
		MyAgentName:   agentName,
		TopicImpl:     types.ResolveStatus{},
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleResolveStatusCreate,
		ModifyHandler: handleResolveStatusModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subResolveStatus = subResolveStatus
	subResolveStatus.Activate()

	subContentTreeConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler:  handleContentTreeCreate,
		ModifyHandler:  handleContentTreeModify,
		DeleteHandler:  handleContentTreeDelete,
		RestartHandler: handleContentTreeRestart,
		WarningTime:    warningTime,
		ErrorTime:      errorTime,
		AgentName:      "zedagent",
		MyAgentName:    agentName,
		TopicImpl:      types.ContentTreeConfig{},
		Ctx:            &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subContentTreeConfig = subContentTreeConfig
	subContentTreeConfig.Activate()

	subKubeLeaderElectInfo, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedkube",
		MyAgentName:   agentName,
		TopicImpl:     types.KubeLeaderElectInfo{},
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleKubeLeaderElectInfoCreate,
		ModifyHandler: handleKubeLeaderElectInfoModify,
		DeleteHandler: handleKubeLeaderElectInfoDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subKubeLeaderElectInfo = subKubeLeaderElectInfo
	_ = subKubeLeaderElectInfo.Activate()

	subKubeNodeInfo, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedkube",
		MyAgentName: agentName,
		TopicImpl:   types.KubeNodeInfo{},
		Activate:    false,
		Ctx:         &ctx,
		WarningTime: warningTime,
		ErrorTime:   errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subKubeNodeInfo = subKubeNodeInfo
	_ = subKubeNodeInfo.Activate()

	ctx.volumeConfigCreateDeferredMap = make(map[string]*types.VolumeConfig)
	ctx.volumeDeleteRetryCount = make(map[string]int)

	subVolumeConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler:  handleVolumeCreate,
		ModifyHandler:  handleVolumeModify,
		DeleteHandler:  handleVolumeDelete,
		RestartHandler: handleVolumeRestart,
		WarningTime:    warningTime,
		ErrorTime:      errorTime,
		AgentName:      "zedagent",
		MyAgentName:    agentName,
		TopicImpl:      types.VolumeConfig{},
		Ctx:            &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subVolumeConfig = subVolumeConfig
	subVolumeConfig.Activate()

	subVolumeRefConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleVolumeRefCreate,
		ModifyHandler: handleVolumeRefModify,
		DeleteHandler: handleVolumeRefDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "zedmanager",
		MyAgentName:   agentName,
		TopicImpl:     types.VolumeRefConfig{},
		Ctx:           &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subVolumeRefConfig = subVolumeRefConfig
	subVolumeRefConfig.Activate()

	subDatastoreConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleDatastoreConfigCreate,
		ModifyHandler: handleDatastoreConfigModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "zedagent",
		TopicImpl:     types.DatastoreConfig{},
		Ctx:           &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subDatastoreConfig = subDatastoreConfig
	subDatastoreConfig.Activate()

	subZVolStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleZVolStatusCreate,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "zfsmanager",
		TopicImpl:     types.ZVolStatus{},
		Ctx:           &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subZVolStatus = subZVolStatus
	subZVolStatus.Activate()

	subVolumesSnapshotConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler:  handleVolumesSnapshotConfigCreate,
		ModifyHandler:  handleVolumesSnapshotConfigModify,
		DeleteHandler:  handleVolumesSnapshotConfigDelete,
		RestartHandler: handleVolumesSnapshotConfigRestarted,
		WarningTime:    warningTime,
		ErrorTime:      errorTime,
		AgentName:      "zedmanager",
		TopicImpl:      types.VolumesSnapshotConfig{},
		Ctx:            &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subVolumesSnapConfig = subVolumesSnapshotConfig
	subVolumesSnapshotConfig.Activate()

	pubVolumesSnapshotStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.VolumesSnapshotStatus{},
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVolumesSnapStatus = pubVolumesSnapshotStatus
	restoreVolumesSnapshotStatuses(&ctx)

	ctx.pubGuestFrozenStatus, err = ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.GuestFrozenStatus{},
		},
	)
	if err != nil {
		log.Fatal(err)
	}

	// For the domain of an app, and whether the app is up
	ctx.subAppInstanceStatus, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		WarningTime: warningTime,
		ErrorTime:   errorTime,
		AgentName:   "zedmanager",
		TopicImpl:   types.AppInstanceStatus{},
		Ctx:         &ctx,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subAppInstanceStatus.Activate()

	if ctx.casClient, err = cas.NewCAS(casClientType); err != nil {
		err = fmt.Errorf("Run: exception while initializing CAS client: %s", err.Error())
		log.Fatal(err)
	}

	//casClient which is commonly used across volumemgr will be closed when volumemgr exits.
	defer ctx.casClient.CloseClient()

	pubVolumeCreatePending, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName:  agentName,
			TopicType:  types.VolumeCreatePending{},
			Persistent: true,
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVolumeCreatePending = pubVolumeCreatePending

	// iterate over saved VolumeCreatePending and remove remaining volumes
	gcPendingCreateVolume(&ctx)

	populateInitBlobStatus(&ctx)

	// First we process the verifierStatus to avoid triggering a download
	// of an image we already have in place.
	// Also we wait for zedagent to send all contentTreeConfig so that we can GC all blobs which
	// doesn't have ConfigTree ref
	for !(ctx.verifierRestarted && ctx.contentTreeRestarted) {
		log.Warnf("Subject to watchdog. Waiting for verifierRestarted")

		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)

		case change := <-subVerifyImageStatus.MsgChan():
			subVerifyImageStatus.ProcessChange(change)

		case change := <-ctx.subContentTreeConfig.MsgChan():
			ctx.subContentTreeConfig.ProcessChange(change)

		case res := <-ctx.worker.MsgChan():
			res.Process(&ctx, true)

		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Functionf("Handling all inputs. Updating .touch file")

	// We will cleanup zero RefCount volumes which were present at boot
	// after a while.
	// We run timer 10 times more often than the limit on LastUse
	// We start the timer once ZedAgentStatus tells us we are receiving
	// config (or using a saved config) to avoid removing volumes when
	// they might become used.
	// XXX should we instead do this immediately when ZedAgentStatus provides
	// the update?
	duration := time.Duration(ctx.vdiskGCTime / 10)
	ctx.gc = time.NewTicker(duration * time.Second)
	ctx.gc.Stop()

	// Create ticker; set when we get the global config
	ctx.deferDelete = time.NewTicker(time.Hour)
	ctx.deferDelete.Stop()

	guestThawTicker := time.NewTicker(guestFrozenCheckInterval)
	defer guestThawTicker.Stop()

	// start the metrics reporting task
	diskMetricsTickerHandle := make(chan interface{})
	log.Functionf("Creating %s at %s", "diskMetricsTimerTask", agentlog.GetMyStack())

	go diskMetricsTimerTask(&ctx, diskMetricsTickerHandle)
	ctx.diskMetricsTickerHandle = <-diskMetricsTickerHandle

	for {
		// Apply any pending global config BEFORE servicing other subscriptions.
		// When the controller raises timer.defer.content.delete and deletes an
		// app in the same config update, the ConfigItemValueMap change and the
		// ContentTreeConfig delete both arrive in our channels; Go select order
		// is nondeterministic, so without this the delete can be handled while
		// deferContentDelete is still 0, taking the IMMEDIATE branch in
		// deleteContentTree and GC-ing the content's blobs the operator meant to
		// retain (forcing a re-download on the next deploy). Draining the
		// global-config channel first applies the new deferContentDelete before
		// any delete in the same batch.
		select {
		case change := <-ctx.subGlobalConfig.MsgChan():
			ctx.subGlobalConfig.ProcessChange(change)
			continue
		default:
		}

		select {
		case change := <-ctx.subGlobalConfig.MsgChan():
			ctx.subGlobalConfig.ProcessChange(change)

		case change := <-subZedAgentStatus.MsgChan():
			subZedAgentStatus.ProcessChange(change)

		case change := <-subDownloaderStatus.MsgChan():
			subDownloaderStatus.ProcessChange(change)

		case change := <-subVerifyImageStatus.MsgChan():
			subVerifyImageStatus.ProcessChange(change)

		case change := <-subResolveStatus.MsgChan():
			ctx.subResolveStatus.ProcessChange(change)

		case change := <-ctx.subContentTreeConfig.MsgChan():
			ctx.subContentTreeConfig.ProcessChange(change)

		case change := <-ctx.subKubeLeaderElectInfo.MsgChan():
			ctx.subKubeLeaderElectInfo.ProcessChange(change)

		case change := <-ctx.subEdgeNodeClusterConfig.MsgChan():
			ctx.subEdgeNodeClusterConfig.ProcessChange(change)

		case change := <-ctx.subKubeNodeInfo.MsgChan():
			ctx.subKubeNodeInfo.ProcessChange(change)

		case change := <-ctx.subVolumeConfig.MsgChan():
			ctx.subVolumeConfig.ProcessChange(change)

		case change := <-ctx.subVolumeRefConfig.MsgChan():
			ctx.subVolumeRefConfig.ProcessChange(change)

		case change := <-ctx.subDatastoreConfig.MsgChan():
			ctx.subDatastoreConfig.ProcessChange(change)

		case change := <-ctx.subZVolStatus.MsgChan():
			ctx.subZVolStatus.ProcessChange(change)

		case change := <-ctx.subVolumesSnapConfig.MsgChan():
			ctx.subVolumesSnapConfig.ProcessChange(change)

		case change := <-ctx.subAppInstanceStatus.MsgChan():
			ctx.subAppInstanceStatus.ProcessChange(change)

		case <-guestThawTicker.C:
			forgetFrozenGuests(&ctx)

		case <-ctx.gc.C:
			start := time.Now()
			gcObjects(&ctx, volumeEncryptedDirName)
			gcObjects(&ctx, volumeClearDirName)
			if ctx.persistType == types.PersistZFS {
				gcDatasets(&ctx, types.VolumeEncryptedZFSDataset)
				gcDatasets(&ctx, types.VolumeClearZFSDataset)
			}
			if ctx.hvTypeKube {
				gcPVCs(&ctx)
			}
			if !ctx.initGced {
				gcUnusedInitObjects(&ctx)
				ctx.initGced = true
			}
			drainKvmCarriedVolumes(&ctx)
			// Re-drive volumes parked in a transient EVE-k cluster-storage
			// error (longhorn/CDI not ready yet, common right after a kvm->k
			// conversion) so they recover once the cluster is up.
			retryFailedClusterVolumeCreate(&ctx)
			// Re-drive volumes whose delete (PVC/Longhorn volume) failed so a
			// transient error - or an unreachable owner node during a purge or
			// cluster update - does not leak the underlying storage forever.
			retryFailedVolumeDelete(&ctx)
			// Re-drive volumes deferred pre-create waiting on EVE-k cluster
			// storage readiness so they proceed once longhorn/CDI come up. Only
			// EVE-k defers here; on other HVs the disk-space deferral is already
			// re-driven by the event-driven callers, so skip the periodic pass.
			if ctx.hvTypeKube {
				reevaluatePendingVolumes(&ctx)
			}
			// Re-drive a replicated volume once its designated node has
			// newly become eligible for backup-DNID takeover. Backup DNID
			// changes nothing in the volume's own config, so no Modify
			// event ever arrives to re-drive doUpdateVol for it.
			if ctx.hvTypeKube {
				reevaluateBackupDNIDVolumes(&ctx)
			}
			// Re-drive a content tree parked at LOADED with no local content
			// once its designated node has newly become eligible for
			// backup-DNID takeover, for the same reason as the volume case
			// above.
			if ctx.hvTypeKube {
				reevaluateBackupDNIDContent(&ctx)
			}
			// Re-drive content trees whose accept-from-PVCs check
			// (contentTreeSatisfiedByPVCs) deferred after spending its
			// per-call live-probe budget; nothing else re-evaluates a
			// content tree sitting idle on that check.
			reevaluatePendingContentTrees(&ctx, types.INITIAL)
			ps.CheckMaxTimeTopic(agentName, "gc", start,
				warningTime, errorTime)

		case <-ctx.deferDelete.C:
			start := time.Now()
			checkDeferredDelete(&ctx)
			ps.CheckMaxTimeTopic(agentName, "deferDelete", start,
				warningTime, errorTime)

		case res := <-ctx.worker.MsgChan():
			res.Process(&ctx, true)

		case <-stillRunning.C:
			// The pool can refuse work while a worker is between two
			// jobs, and then no result may come to retry on.
			driveSnapshots(&ctx)
			// Otherwise volumes held for the tie-breaker config wait
			// for the gc tick.
			if ctx.getTieBreakerPending() != "" && clusterVolumeCreateReady(&ctx) {
				reevaluatePendingVolumes(&ctx)
			}
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
}

// gcUnusedInitObjects this method will garbage collect all unused resource during init
func gcUnusedInitObjects(ctx *volumemgrContext) {
	log.Functionf("gcUnusedInitObjects")
	gcBlobStatus(ctx)
	gcVerifyImageConfig(ctx)
	gcImagesFromCAS(ctx)
}

func handleVerifierRestarted(ctxArg interface{}, restartCounter int) {
	ctx := ctxArg.(*volumemgrContext)

	log.Functionf("handleVerifierRestarted(%d)", restartCounter)
	if restartCounter != 0 {
		ctx.verifierRestarted = true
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

	ctx := ctxArg.(*volumemgrContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigImpl: ignoring %s", key)
		return
	}
	log.Functionf("handleGlobalConfigImpl for %s", key)
	gcp := agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	if gcp != nil {
		// Set max retries for blob download from global config
		if gcp.GlobalValueInt(types.BlobDownloadMaxRetries) != 0 {
			blobDownloadMaxRetries = gcp.GlobalValueInt(types.BlobDownloadMaxRetries)
		}
		// Resize the background worker pool. The pool does not exist yet when
		// the first global config arrives (it is created right after the
		// GCInitialized wait, sized from the config), and SetMaxWorkers is
		// pool-only, so a plain worker would be left alone.
		if n := gcp.GlobalValueInt(types.VolumemgrWorkerPoolSize); n != 0 {
			if pool, ok := ctx.worker.(*worker.Pool); ok {
				pool.SetMaxWorkers(int(n))
			}
		}
		maybeUpdateConfigItems(ctx, gcp)
		ctx.globalConfig = gcp
		ctx.GCInitialized = true
	}
	log.Functionf("handleGlobalConfigImpl done for %s", key)
}

func handleGlobalConfigDelete(ctxArg interface{}, key string,
	statusArg interface{}) {

	ctx := ctxArg.(*volumemgrContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigDelete: ignoring %s", key)
		return
	}
	log.Functionf("handleGlobalConfigDelete for %s", key)
	agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	*ctx.globalConfig = *types.DefaultConfigItemValueMap()
	log.Functionf("handleGlobalConfigDelete done for %s", key)
}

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

	ctx := ctxArg.(*volumemgrContext)
	status := statusArg.(types.ZedAgentStatus)
	if status.MaintenanceMode {
		// Do not trigger GC
		return
	}
	switch status.ConfigGetStatus {
	case types.ConfigGetSuccess, types.ConfigGetReadSaved:
		ctx.usingConfig = true
		duration := time.Duration(ctx.vdiskGCTime / 10)
		ctx.gc = time.NewTicker(duration * time.Second)
	}
}

func maybeUpdateConfigItems(ctx *volumemgrContext, newConfigItemValueMap *types.ConfigItemValueMap) {
	log.Functionf("maybeUpdateConfigItems")
	oldConfigItemValueMap := ctx.globalConfig

	if newConfigItemValueMap.GlobalValueInt(types.VdiskGCTime) != 0 &&
		newConfigItemValueMap.GlobalValueInt(types.VdiskGCTime) !=
			oldConfigItemValueMap.GlobalValueInt(types.VdiskGCTime) {
		log.Functionf("maybeUpdateConfigItems: Updating vdiskGCTime from %d to %d",
			oldConfigItemValueMap.GlobalValueInt(types.VdiskGCTime),
			newConfigItemValueMap.GlobalValueInt(types.VdiskGCTime))
		ctx.vdiskGCTime = newConfigItemValueMap.GlobalValueInt(types.VdiskGCTime)
	}

	if newConfigItemValueMap.GlobalValueInt(types.DiskScanMetricInterval) != 0 &&
		newConfigItemValueMap.GlobalValueInt(types.DiskScanMetricInterval) !=
			oldConfigItemValueMap.GlobalValueInt(types.DiskScanMetricInterval) {
		log.Functionf("maybeUpdateConfigItems: Updating DiskScanMetricInterval from %d to %d",
			oldConfigItemValueMap.GlobalValueInt(types.DiskScanMetricInterval),
			newConfigItemValueMap.GlobalValueInt(types.DiskScanMetricInterval))
		diskMetricInterval := time.Duration(newConfigItemValueMap.
			GlobalValueInt(types.DiskScanMetricInterval)) * time.Second
		maxInterval := float64(diskMetricInterval)
		minInterval := maxInterval * 0.3
		// The status ticker exists before the disk metrics one, which only
		// starts after the EVE-k cluster-storage wait.
		if ctx.statusTickerHandle != nil {
			flextimer.UpdateRangeTicker(ctx.statusTickerHandle,
				time.Duration(minInterval), time.Duration(maxInterval))
			flextimer.TickNow(ctx.statusTickerHandle)
		}
		if ctx.diskMetricsTickerHandle == nil {
			log.Warnf("maybeUpdateConfigItems: no diskMetricsTickerHandle yet")
		} else {
			flextimer.UpdateRangeTicker(ctx.diskMetricsTickerHandle,
				time.Duration(minInterval), time.Duration(maxInterval))
			// Force an immediate timeout since timer could have decreased
			flextimer.TickNow(ctx.diskMetricsTickerHandle)
		}
	}
	newDC := newConfigItemValueMap.GlobalValueInt(types.DeferContentDelete)
	oldDC := oldConfigItemValueMap.GlobalValueInt(types.DeferContentDelete)
	if newDC != oldDC {
		log.Noticef("maybeUpdateConfigItems: Updating deferContentDelete from %d to %d",
			oldDC, newDC)
		ctx.deferContentDelete = newDC
		if newDC == 0 {
			ctx.deferDelete.Stop()
		} else {
			// Run ten times as often as lifetime, but at least every
			// second: integer division truncates values 1..9 to 0,
			// and time.NewTicker(0) panics.
			seconds := max(uint32(1), ctx.deferContentDelete/10)
			ctx.deferDelete = time.NewTicker(time.Duration(seconds) * time.Second)
		}
	}
}

func handleCapabilitiesCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleCapabilitiesImpl(ctxArg, key, statusArg)
}

func handleCapabilitiesModify(ctxArg interface{}, key string,
	statusArg, _ interface{}) {
	handleCapabilitiesImpl(ctxArg, key, statusArg)
}

func handleCapabilitiesImpl(ctxArg interface{}, _ string,
	statusArg interface{}) {

	ctx := ctxArg.(*volumemgrContext)
	status, ok := statusArg.(types.Capabilities)
	if !ok {
		log.Fatalf("Unexpected type from subCapabilities: %T", statusArg)
	}
	ctx.capabilities = &status
}

// GetCapabilities returns stored capabilities
func (ctxPtr *volumemgrContext) GetCapabilities() *types.Capabilities {
	return ctxPtr.capabilities
}
