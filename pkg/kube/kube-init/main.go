// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package main implements kube-init — the daemon that brings up k3s
// inside the EVE kube linuxkit container and supervises it.
//
// The daemon is structured as a finite state machine. State entry
// actions launch background work that posts a completion event
// back to a single event channel; the main loop dispatches on that
// channel and never blocks. The control socket
// (/run/k3s-supervisor.sock) accepts status/restart/stop/prepare-reboot
// requests from the moment the daemon starts, including during long
// first-boot install passes.
//
// Happy path (first boot):
//
//	INIT → INSTALLING → STARTING_CTRD → WAITING_COMMIT → CONFIGURING
//	     → IMPORTING → STARTING_K3S → WAIT_K3S_READY → DEPLOYING → RUNNING
//
// WAITING_COMMIT holds the bring-up while an overlayfs snapshot is left
// and the running partition is not committed: on the first boot after an
// upgrade from a release that unpacked its images into overlayfs.
// IMPORTING moves those images into EROFS, and until the commit EVE can
// still fall back to that release, which must find them as it left them;
// IMPORTING checks again and goes back to WAITING_COMMIT. Every other boot
// passes straight through. The witness, which has no containerd, goes
// from INSTALLING to CONFIGURING and never waits.
//
// Lifecycle branches:
//
//	BACKOFF              — exponential wait after k3s exit
//	STOPPING_K3S         — graceful k3s shutdown in progress
//	RUNNING_HOOKS        — operator-defined pre-restart scripts
//	CLUSTER_TRANSITION   — single↔HA mode flip runner
//	PREPARING_REBOOT     — k3s stopped, system images copied, reboot next
//	SHUTTING_DOWN        — clean daemon exit
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"gopkg.in/natefinch/lumberjack.v2"

	"github.com/lf-edge/eve/pkg/kube/kube-init/clusterconn"
	"github.com/lf-edge/eve/pkg/kube/kube-init/clustermode"
	"github.com/lf-edge/eve/pkg/kube/kube-init/components"
	"github.com/lf-edge/eve/pkg/kube/kube-init/deploy"
	"github.com/lf-edge/eve/pkg/kube/kube-init/edgenodeinfo"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/etcd"
	"github.com/lf-edge/eve/pkg/kube/kube-init/images"
	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kcus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeinitstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/mgmtproxy"
	"github.com/lf-edge/eve/pkg/kube/kube-init/monitor"
	"github.com/lf-edge/eve/pkg/kube/kube-init/nodeagentstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/prereqs"
	"github.com/lf-edge/eve/pkg/kube/kube-init/pubsubclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/quorum"
	"github.com/lf-edge/eve/pkg/kube/kube-init/role"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	"github.com/lf-edge/eve/pkg/kube/kube-init/tiebreaker"
	"github.com/lf-edge/eve/pkg/kube/kube-init/update"
	"github.com/lf-edge/eve/pkg/kube/kube-init/witness"
	"github.com/lf-edge/eve/pkg/kube/kube-init/witnessstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/zbootstatus"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// ===========================================================================
// Events
// ===========================================================================

// EventType identifies which transition signal arrived.
type EventType int

// Event-type values. Each constant's trailing comment documents
// the signal that produces the event; the FSM dispatches on these
// in handleEvent. Order is significant only insofar as String()'s
// switch lists them in the same order — see String().
const (
	EvTick            EventType = iota // reserved heartbeat
	EvPrereqsDone                      // prereqs.RunAll finished
	EvInstallDone                      // k3s.EnsureInstalled finished
	EvContainerdReady                  // containerd socket appeared
	EvCommitWaitDone                   // update committed, or nothing waits for it
	EvConfigureDone                    // k3s.Configure + CNI staging finished
	EvK3sStarted                       // kubeconfig appeared after k3s fork
	EvImagesDone                       // images.Prepare finished
	EvK3sReady                         // k3s node reports Ready
	EvDeployDone                       // components.DeployAll finished
	EvUpgradeDone                      // component update pass finished
	EvSnapshotDone                     // /var/lib snapshot + markers written
	EvK3sExited                        // supervisor.Done fired
	EvStopDone                         // supervisor.Stop finished, ports freed
	EvHooksDone                        // supervisor.RunHooks finished
	EvHooksFailed                      // a required hook failed; k3s must not start
	EvBackoffExpired                   // backoff timer fired
	EvSocketRestart                    // control socket "restart"
	EvSocketStatus                     // control socket "status"
	EvSocketStop                       // control socket "stop"
	EvPrepareReboot                    // control socket "prepare-reboot"
	EvSIGHUP                           // OS SIGHUP
	EvSIGTERM                          // OS SIGTERM / SIGINT
	EvConfigChange                     // monitor: user override changed
	EvClusterRecycle                   // monitor: generic recycle
	EvHealthTick                       // health-check timer fired
	EvHealthDone                       // health-check worker finished
	EvUpdateRetry                      // health worker: a pending pass can start
	EvSingleToCluster                  // monitor: ENC appeared
	EvQuorumRecovery                   // monitor: recovery generation changed
	EvRecoveryDone                     // quorum runner finished
	EvClusterToSingle                  // monitor: ENC removed
	EvTransitionDone                   // clustermode runner finished
	EvSupersedeDone                    // superseded-image removal finished
	EvWorkStopped                      // cancelled work returned, or the wait for it ended
	EvPrepareDone                      // PREPARING_REBOOT work finished, reply in Detail
	EvError                            // async work returned err
	EvRetry                            // re-enter current state after a delay
)

// String renders EventType for logging. Uses an explicit switch
// rather than a slice-index lookup so a reordered iota cannot
// silently produce wrong log lines — every constant is named
// directly and the compiler flags a rename.
func (e EventType) String() string {
	switch e {
	case EvTick:
		return "EvTick"
	case EvPrereqsDone:
		return "EvPrereqsDone"
	case EvInstallDone:
		return "EvInstallDone"
	case EvContainerdReady:
		return "EvContainerdReady"
	case EvCommitWaitDone:
		return "EvCommitWaitDone"
	case EvConfigureDone:
		return "EvConfigureDone"
	case EvK3sStarted:
		return "EvK3sStarted"
	case EvImagesDone:
		return "EvImagesDone"
	case EvK3sReady:
		return "EvK3sReady"
	case EvDeployDone:
		return "EvDeployDone"
	case EvUpgradeDone:
		return "EvUpgradeDone"
	case EvSnapshotDone:
		return "EvSnapshotDone"
	case EvK3sExited:
		return "EvK3sExited"
	case EvStopDone:
		return "EvStopDone"
	case EvHooksDone:
		return "EvHooksDone"
	case EvHooksFailed:
		return "EvHooksFailed"
	case EvBackoffExpired:
		return "EvBackoffExpired"
	case EvSocketRestart:
		return "EvSocketRestart"
	case EvSocketStatus:
		return "EvSocketStatus"
	case EvSocketStop:
		return "EvSocketStop"
	case EvPrepareReboot:
		return "EvPrepareReboot"
	case EvSIGHUP:
		return "EvSIGHUP"
	case EvSIGTERM:
		return "EvSIGTERM"
	case EvConfigChange:
		return "EvConfigChange"
	case EvClusterRecycle:
		return "EvClusterRecycle"
	case EvHealthTick:
		return "EvHealthTick"
	case EvHealthDone:
		return "EvHealthDone"
	case EvUpdateRetry:
		return "EvUpdateRetry"
	case EvSingleToCluster:
		return "EvSingleToCluster"
	case EvClusterToSingle:
		return "EvClusterToSingle"
	case EvTransitionDone:
		return "EvTransitionDone"
	case EvSupersedeDone:
		return "EvSupersedeDone"
	case EvWorkStopped:
		return "EvWorkStopped"
	case EvPrepareDone:
		return "EvPrepareDone"
	case EvError:
		return "EvError"
	case EvRetry:
		return "EvRetry"
	}
	return fmt.Sprintf("EvUnknown(%d)", e)
}

// Event carries a typed notification through the FSM's event channel.
type Event struct {
	Type   EventType
	Err    error       // EvError, EvK3sExited, EvSupersedeDone, EvWorkStopped
	Reply  chan string // EvSocketStatus, EvPrepareReboot response channel
	Detail string      // informational payload; EvPrepareDone: the reply
	InUse  bool        // EvSupersedeDone: images containers use were kept

	// Seq is the startAsync generation that produced a done or EvError
	// event, so a result queued before its worker was cancelled can be
	// told from the current worker's.
	Seq uint64

	// HookResults carries what RunHooks observed, on EvHooksDone and
	// EvHooksFailed.
	HookResults []k3s.HookResult
}

// initResult carries values computed by the StateInit goroutine
// back to handleInit. The startAsync channel synchronisation
// happens-after the worker writes initResult, so handleInit sees
// the fully-published struct.
type initResult struct {
	deviceName      string
	uuid            string
	eveRelease      string
	installKubevirt bool
	installCDI      bool
	phase           Phase
}

// ===========================================================================
// States
// ===========================================================================

// State enumerates the FSM positions.
type State int

// FSM state values. Each constant's trailing comment summarises
// the entry action launched in enterState. String() must list
// every value in the same order.
const (
	StateInit              State = iota // run system prerequisites
	StateInstalling                     // install / unpack k3s
	StateStartingCtrd                   // start user containerd, wait for socket
	StateWaitingCommit                  // hold an overlayfs upgrade until the commit
	StateConfiguring                    // write k3s config drop-ins
	StateStartingK3s                    // launch k3s, wait for kubeconfig
	StateImporting                      // import container images
	StateWaitK3sReady                   // wait for node Ready
	StateDeploying                      // deploy cluster components
	StateWaitUpgrade                    // run the pending component update pass
	StateSnapshot                       // quiesce k3s and snapshot /var/lib
	StateRunning                        // steady-state supervision
	StateBackoff                        // exponential wait after exit
	StateStoppingK3s                    // graceful supervisor.Stop
	StateRunningHooks                   // pre-restart hooks
	StateClusterTransition              // single↔HA runner
	StateShuttingDown                   // clean daemon exit
	StateWitnessIdle                    // witness configured off, nothing running
	StateQuorumRecovery                 // converging to the controller's recovery generation
	StatePreparingReboot                // stop k3s and copy the system images for a reboot
)

// String renders State for logging. Switch-based for the same
// reason as EventType.String: an iota reorder must not silently
// produce wrong log lines.
func (s State) String() string {
	switch s {
	case StateInit:
		return "INIT"
	case StateInstalling:
		return "INSTALLING"
	case StateStartingCtrd:
		return "STARTING_CTRD"
	case StateWaitingCommit:
		return "WAITING_COMMIT"
	case StateConfiguring:
		return "CONFIGURING"
	case StateStartingK3s:
		return "STARTING_K3S"
	case StateImporting:
		return "IMPORTING"
	case StateWaitK3sReady:
		return "WAIT_K3S_READY"
	case StateDeploying:
		return "DEPLOYING"
	case StateWaitUpgrade:
		return "WAIT_UPGRADE"
	case StateSnapshot:
		return "SNAPSHOT"
	case StateRunning:
		return "RUNNING"
	case StateBackoff:
		return "BACKOFF"
	case StateStoppingK3s:
		return "STOPPING_K3S"
	case StateRunningHooks:
		return "RUNNING_HOOKS"
	case StateClusterTransition:
		return "CLUSTER_TRANSITION"
	case StateShuttingDown:
		return "SHUTTING_DOWN"
	case StateWitnessIdle:
		return "WITNESS_IDLE"
	case StateQuorumRecovery:
		return "QUORUM_RECOVERY"
	case StatePreparingReboot:
		return "PREPARING_REBOOT"
	}
	return fmt.Sprintf("UNKNOWN(%d)", s)
}

// ===========================================================================
// Phase — controls what follows WAIT_K3S_READY
// ===========================================================================

// Phase tracks which post-start sequence to follow.
type Phase int

// Phase values picked by INIT (from the persisted "initialized"
// marker) and by transitions that need a recycle (cluster mode
// flip, full-recycle restart). handleWaitK3sReady dispatches on
// this: a first boot goes on to DEPLOYING, the others straight
// to RUNNING.
const (
	PhaseFirstBoot Phase = iota // full deploy sequence (fresh device)
	PhaseSteady                 // post-first-boot bring-up; skip DEPLOYING
	PhaseRecycle                // re-configure + re-deploy (cluster-mode flip)
)

func (p Phase) String() string {
	switch p {
	case PhaseFirstBoot:
		return "first-boot"
	case PhaseSteady:
		return "steady"
	case PhaseRecycle:
		return "recycle"
	}
	return fmt.Sprintf("phase(%d)", p)
}

// Component update pass outcomes, as published in
// KubeInitStatus.UpdateState. The empty value means no pass was needed.
const (
	updateStateNone       = "none"
	updateStateInProgress = "in_progress"
	updateStateCompleted  = "completed"
	updateStateFailed     = "failed"
	updateStateDeferred   = "deferred"
)

// ===========================================================================
// Restart reasons
// ===========================================================================

// restartReason describes why a k3s restart was requested.
//
// Two invariants live in the numeric values:
//
//   - Numeric ordering encodes priority: queueRestart keeps the
//     highest, so a cluster recycle outranks a SIGHUP outranks a
//     crash. Reordering the constants reorders priority — do not.
//
//   - Values 3..6 happen to match monitor.Restart* by convention,
//     for human readability. The bridge in bridgeMonitorRestarts
//     does an explicit switch; the alignment is NOT load-bearing,
//     but a parity test in main_test.go pins it so a future drift
//     fails CI rather than silently producing the wrong restart
//     reason on the status socket.
//
// Defined type (not alias) so staticcheck flags non-exhaustive
// switches and an int from elsewhere can't be assigned without an
// explicit cast.
type restartReason int

const (
	restartCrash           restartReason = 0
	restartSocket          restartReason = 1
	restartSIGHUP          restartReason = 2
	restartConfigChange    restartReason = 3 // == monitor.RestartConfigChange
	restartFullRecycle     restartReason = 4 // == monitor.RestartFullRecycle
	restartSingleToCluster restartReason = 5 // == monitor.RestartSingleToCluster
	restartClusterToSingle restartReason = 6 // == monitor.RestartClusterToSingle
	restartQuorumRecovery  restartReason = 7 // == monitor.RestartQuorumRecovery
)

func restartReasonString(r restartReason) string {
	switch r {
	case restartCrash:
		return "crash"
	case restartSocket:
		return "socket-restart"
	case restartSIGHUP:
		return "SIGHUP"
	case restartConfigChange:
		return "config-change"
	case restartFullRecycle:
		return "full-recycle"
	case restartSingleToCluster:
		return "single-to-cluster"
	case restartQuorumRecovery:
		return "quorum-recovery"
	case restartClusterToSingle:
		return "cluster-to-single"
	}
	return fmt.Sprintf("unknown(%d)", r)
}

// needsHooks reports whether the pre-restart hooks should fire for
// reason. Crash recovery deliberately skips hooks — they would run
// against an already-dead k3s and add latency to backoff recovery.
func needsHooks(r restartReason) bool {
	return r != restartCrash
}

// setTransitionStep / getTransitionStep are the synchronised
// accessors for d.transitionStep. The setter is called from the
// transition worker goroutine via the progress callback; the
// getter is called from statusString on the event loop.
func (d *daemon) setTransitionStep(step string) {
	d.transitionMu.Lock()
	d.transitionStep = step
	d.transitionMu.Unlock()
}

func (d *daemon) getTransitionStep() string {
	d.transitionMu.Lock()
	step := d.transitionStep
	d.transitionMu.Unlock()
	return step
}

// ===========================================================================
// Constants
// ===========================================================================

const (
	minBackoff      = 5 * time.Second
	maxBackoff      = 5 * time.Minute
	stableThreshold = 30 * time.Second // k3s uptime that resets backoff

	healthCheckInterval = 15 * time.Second
	errorRetryDelay     = 5 * time.Second
	// waitUpgradeErrorLimit caps the retries of a WAIT_UPGRADE error in
	// place, pillar's gate closed, before the pass is deferred.
	waitUpgradeErrorLimit = 6

	// passRetryInterval is how often RUNNING asks whether a pending
	// component pass, deferred or owed since, can start.
	passRetryInterval = 10 * time.Minute

	kubeconfigTimeout = 30 * time.Minute
	readinessTimeout  = 30 * time.Minute

	// prepareRebootTimeout bounds a prepare-reboot request on the
	// control socket. nodeagent gives up after 10 minutes.
	prepareRebootTimeout = 15 * time.Minute
	// workExitTimeout bounds how long PREPARING_REBOOT waits for the
	// work it cancelled to return.
	workExitTimeout = 2 * time.Minute
)

// socketPath is the control socket k3s-sctl dials. Role-dependent: both
// containers share /run, and whichever process bound last would
// otherwise answer for both.
var socketPath = role.Pick(
	"/run/k3s-supervisor.sock", "/run/witness-supervisor.sock")

// ===========================================================================
// daemon
// ===========================================================================

// daemon holds runtime state for the kube-init process. Field
// access is single-threaded: every read and write happens from the
// run loop goroutine, except for transitionStep (documented below).
type daemon struct {
	// Identity, populated during INIT.
	deviceName      string
	uuid            string
	eveRelease      string
	installKubevirt bool
	installCDI      bool

	// initRes is the work-goroutine's output. The channel send in
	// startAsync happens-after the write, so handleInit sees the
	// published struct after EvPrereqsDone arrives.
	initRes *initResult

	// recovery is the action QUORUM_RECOVERY is performing.
	recovery quorum.Intent

	// deferredClusterToSingle records a withdrawal that arrived while a
	// recovery or a reboot preparation was in flight, to be applied once
	// it finishes.
	deferredClusterToSingle bool

	// witnessIP is the address this witness serves etcd on, remembered
	// from the last CONFIGURING so status reports can echo it.
	witnessIP string

	// FSM state.
	state          State
	phase          Phase
	pendingRestart *restartReason // queued restart reason, or nil
	lastError      error          // last error, surfaced via status socket
	restartReason  restartReason  // reason for current stop cycle

	// k3s process.
	supervisor   *k3s.Supervisor
	k3sStartedAt time.Time
	restartCount int
	backoff      time.Duration
	backoffTimer *time.Timer

	// hookResults is the last pre-restart hook run, reported by the
	// control socket.
	hookResults []k3s.HookResult

	// bootAt is when the daemon started and stateEnteredAt when the
	// current state was entered. Both exist so every transition can log
	// how long the previous state took and how far into the boot we are,
	// which is what makes two boots comparable without hand-diffing
	// timestamps.
	bootAt         time.Time
	stateEnteredAt time.Time

	// lastRetryLogged is the last retry reason printed, so a gate that
	// holds for minutes logs once rather than on every retry.
	lastRetryLogged string

	// witnessPruneAsked records that this witness has already asked the
	// node to clear stale members for the cold join in progress, so the
	// request is raised once rather than on every CONFIGURING retry.
	witnessPruneAsked bool

	// cpuLoan is the widened cpuset held for the duration of a first
	// boot, given back on reaching RUNNING.
	cpuLoan *prereqs.CPUSetLoan

	// signals carries component readiness for the control socket and
	// for consumers whose producer is outside the deploy graph. Lives
	// for the daemon's lifetime so a re-entered DEPLOYING keeps what
	// earlier passes established.
	signals *deploy.Bus

	// Event bus.
	eventCh chan Event

	// Background workers.
	mon *monitor.Monitor

	// joinStageReached is the furthest joinStageRank this join episode
	// has reached, so the watchdog is kicked on advance rather than on
	// every state change. Reset when a join completes.
	joinStageReached int

	// statusPublishReady gates KubeInitStatus publication until the
	// publisher exists. Transitions happen before pubsub is wired, and
	// a failed publish there is expected, not worth logging.
	statusPublishReady bool
	cancelWork         context.CancelFunc // cancel current async work goroutine
	asyncSeq           uint64             // generation of the latest startAsync
	cancelExit         context.CancelFunc // cancel k3s exit watcher

	// RUNNING-scoped context. Cancelled when leaving RUNNING so
	// bridgeMonitorRestarts and forwardHealthTicks exit promptly
	// instead of leaking until top-level ctx cancellation.
	runningCtx    context.Context
	cancelRunning context.CancelFunc

	// Health check ticker (active only in RUNNING).
	healthTicker *time.Ticker

	// healthInflight gates the health worker: ticks are dropped
	// while a worker is already running so a slow kubectl call
	// cannot back the event channel up.
	healthInflight bool

	// servicelbCleanup is re-armed on every k3s start and run by the
	// health worker.
	servicelbCleanup components.ServiceLBCleanup

	// transitionStep names the cluster-mode transition step
	// currently executing (e.g. "rotate-token"). Written by the
	// transition worker goroutine via its progress callback; read
	// only by statusString on the event loop. Strings are
	// (ptr,len) pairs in Go — an unsynchronised read can produce
	// a torn header — so this field is guarded by transitionMu.
	// Access only via setTransitionStep / getTransitionStep.
	transitionMu   sync.Mutex
	transitionStep string

	// leavingCluster mirrors a cluster to single transition for readers
	// off the event loop (clusterconn).
	leavingCluster atomic.Bool

	monRestartCh chan monitor.RestartReason

	// psMgr is the shared pubsub subscription manager. Subscribers
	// across kube-init packages register topics on it before the
	// run loop is started in main.
	psMgr *pubsubclient.Manager

	// kc is the process-wide k8s client-go bundle. Constructed
	// lazily by initKubeclient once k3s reports Ready (the
	// kubeconfig file exists and the API is reachable) and reused
	// for the daemon lifetime — informer caches survive between
	// work-goroutine cycles. Also registered as kubeclient.Default()
	// so leaf subsystems can consume it without threading.
	kc *kubeclient.Client

	// rootCtx is the top-level daemon ctx captured by run(). Used
	// by initKubeclient to tie the shared informer factory
	// goroutines to daemon lifetime — not to workCtx, which is
	// per-attempt and would stop informers after each deploy pass.
	rootCtx context.Context

	// componentsReady, updateState and updateError describe the
	// component update pass of this boot and are published in
	// KubeInitStatus for pillar. Written on the event loop only.
	componentsReady bool
	updateState     string
	updateError     string
	// lastPassTry is when a pass last ran or was last asked whether it
	// could start. Written on the event loop only.
	lastPassTry time.Time
	// waitUpgradeErrors counts the errors retried in the current visit
	// to WAIT_UPGRADE. Written on the event loop only.
	waitUpgradeErrors int
	// k3sSwapStop is set by the WAIT_UPGRADE work just before it stops
	// k3s to swap its binary, so the event loop takes that exit as
	// planned rather than as a crash.
	k3sSwapStop atomic.Bool

	// stateMirrorCh carries the latest FSM state to the goroutine
	// that mirrors it onto the Node object. Nil in tests.
	stateMirrorCh chan stateMirrorMsg

	// passPendingFn overrides componentPassPending in tests.
	passPendingFn func() bool

	// enterStateFn is the state-entry dispatcher. Defaults to
	// d.enterState; tests replace it with a no-op to isolate the
	// transition graph from real work.
	enterStateFn func(context.Context)

	// startContainerdWatchdog starts the user-containerd watchdog.
	// Defaults to monitor.StartContainerdWatchdog; tests replace it so
	// the FSM tests never restart a real containerd.
	startContainerdWatchdog func(context.Context)
	// containerdRunning reports whether the user containerd process is
	// running. Defaults to prereqs.ContainerdRunning; tests replace it.
	containerdRunning func() bool

	// overlayfsLeft reports whether an overlayfs snapshot is left, for
	// holdForCommit. Defaults to images.OverlayfsSnapshotsLeft on the
	// user containerd; tests replace it.
	overlayfsLeft func(context.Context) (bool, error)

	// containerdExited reports whether the user containerd is gone.
	// Defaults to prereqs.ContainerdExited; tests replace it.
	containerdExited func() bool

	// prepareImages is IMPORTING's work, told whether the running
	// partition is committed: the migration runs only then. Defaults to
	// images.Prepare; tests replace it.
	prepareImages func(ctx context.Context, committed bool) error

	// appliedVsBuild compares the component version the node last
	// applied with this build's: -1 while its pass is pending, when the
	// cluster may still run the images this payload superseded; 1 after
	// a forced fallback, when it runs a newer release's. Superseded
	// images go, and links become copies, only at 0. Defaults to
	// update.AppliedVersionCmp; tests replace it.
	appliedVsBuild func() int
	// stopK3s stops k3s for PREPARING_REBOOT. Defaults to the
	// supervisor's Stop; tests replace it.
	stopK3s func() error
	// copyPayload turns the payload's links into copies on /persist.
	// Defaults to images.CopyPayloadLinks; tests replace it.
	copyPayload func() (images.CopyResult, error)
	// removeSuperseded deletes the images this payload superseded, but
	// those containers use. Defaults to images.RemoveSupersededImages;
	// tests replace it.
	removeSuperseded func(context.Context) (images.SupersedeResult, error)
	// supersededRemoved records that removeSuperseded succeeded, keeping
	// nothing, in this process, and removingSuperseded that RUNNING runs
	// it now. supersedeRetryAt is when RUNNING runs it again after it
	// kept images containers use.
	supersededRemoved  bool
	removingSuperseded bool
	supersedeRetryAt   time.Time
	// k3sBase reports whether the cluster is K3S_BASE, which runs no
	// component pass: its nodes keep the system images as links.
	// Defaults to the cluster type; tests replace it.
	k3sBase func() bool
	// startServices starts RUNNING's CNI DHCP daemon and monitor.
	// Defaults to d.startRunningServices; tests replace it.
	startServices func(ctx context.Context)
	// prepareResult is PREPARING_REBOOT's reply once its work is done,
	// and prepareWaiters the requests waiting for it.
	prepareResult  string
	prepareWaiters []chan string
	// unfinishedWork tracks the background work started on the loop
	// (runningWork drops what has returned). PREPARING_REBOOT waits for
	// it, up to workExitBound (workExitTimeout; tests shorten it).
	unfinishedWork []workItem
	workExitBound  time.Duration
}

// ===========================================================================
// main
// ===========================================================================

// crashLogPath is where the runtime is told to write panics. Its own
// file because the daemon log goes through lumberjack, which is a writer
// rather than a file, and the runtime needs a file descriptor.
var crashLogPath = role.Pick(
	"/persist/kubelog/k3s-init-crash.log",
	"/persist/kubelog/witness-crash.log")

// setupCrashLog persists panics, and reports one left by a previous run.
//
// The runtime writes them straight to stderr, which for this service is a
// FIFO nothing archives, so a crash used to leave the daemon log ending
// mid-sentence and no trace anywhere: indistinguishable from a clean stop.
// SetCrashOutput adds a file without taking the report away from stderr,
// so the container collector still sees it too.
func setupCrashLog() {
	rotateCrashLog(crashLogPath)
	f, err := os.OpenFile(crashLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("warning: open crash log %s: %v", crashLogPath, err)
		return
	}
	// Deliberately not closed: the runtime writes through this for the
	// life of the process, and it is one descriptor.
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		log.Printf("warning: direct panics to %s: %v", crashLogPath, err)
	}
}

// rotateCrashLog keeps a report left by a previous run as path.prev,
// replacing an older one, so a crash loop keeps the latest report instead
// of growing the file without limit, and reports it once.
func rotateCrashLog(path string) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 {
		return
	}
	prev := path + ".prev"
	if err := os.Rename(path, prev); err != nil {
		log.Printf("warning: rotate crash log %s: %v", path, err)
		return
	}
	log.Printf("WARNING: a previous run left a crash report, kept as %s (%d bytes)",
		prev, fi.Size())
}

func main() {
	// Tee logs to stderr (container log collector) and a rotated
	// file under /persist so logs survive container restart.
	if err := os.MkdirAll("/persist/kubelog", 0755); err != nil {
		log.Printf("kube-init: mkdir /persist/kubelog: %v", err)
	}
	lj := &lumberjack.Logger{
		Filename: role.Pick(
			"/persist/kubelog/k3s-install.log",
			"/persist/kubelog/witness-install.log"),
		MaxSize:    5, // MB
		MaxBackups: 3,
		LocalTime:  true,
		Compress:   false,
	}
	log.SetOutput(io.MultiWriter(os.Stderr, lj))
	log.SetPrefix(role.AgentName() + ": ")
	log.SetFlags(log.Ldate | log.Ltime)
	log.Printf("starting %s daemon (pid=%d, arch=%s)",
		role.AgentName(), os.Getpid(), runtime.GOARCH)
	setupCrashLog()

	// Construct the pubsub manager. kube-init uses this to
	// subscribe to EdgeNodeClusterStatus / KubeConfig /
	// KubeClusterUpdateStatus / EdgeNodeInfo /
	// EdgeNodeClusterConfig instead of polling the JSON files
	// those topics drop under /run and /persist. The manager
	// pattern (mirroring pkg/pillar/cmd/monitor) lets each
	// subscriber package register its topic+handlers separately,
	// then a single goroutine drives them all through
	// pubsub.MultiChannelWatch. Subscriptions themselves come in
	// follow-up commits; this is the foundation that ensures the
	// pubsub library is reachable from inside the kube container.
	psLogger := logrus.New()
	psLogger.SetOutput(io.MultiWriter(os.Stderr, lj))
	psMgr, err := pubsubclient.New(psLogger)
	if err != nil {
		log.Fatalf("pubsub init: %v", err)
	}
	log.Printf("pubsub manager constructed (agent=%s)", pubsubclient.AgentName())

	if role.IsWitness() {
		// Only the witness's own process can report its membership:
		// it has no Node object to annotate and no kube API to reach.
		if err := witnessstatus.RegisterPublisher(psMgr); err != nil {
			log.Fatalf("witness status publisher: %v", err)
		}
	} else if err := witnessstatus.RegisterSubscriber(psMgr); err != nil {
		// The kube role forwards what a witness on this device
		// publishes onto its own Node object. A device with no witness
		// simply never receives anything on the topic.
		log.Fatalf("witness status subscriber: %v", err)
	}
	if !role.IsWitness() {
		if err := clusterconn.RegisterPublisher(psMgr); err != nil {
			log.Fatalf("cluster connection publisher: %v", err)
		}
	}

	// Register all topic subscribers before psMgr.Run starts —
	// the Manager activates registered subscriptions at Run time
	// so the order of registration calls doesn't matter, but
	// every subscriber must be registered first.
	if err := edgenodeinfo.Register(psMgr); err != nil {
		log.Fatalf("register EdgeNodeInfo subscription: %v", err)
	}
	if err := kubeconfig.Register(psMgr); err != nil {
		log.Fatalf("register KubeConfig subscription: %v", err)
	}
	if !role.IsWitness() {
		if err := kcus.Register(psMgr); err != nil {
			log.Fatalf("register KubeClusterUpdateStatus subscription: %v", err)
		}
		if err := nodeagentstatus.Register(psMgr); err != nil {
			log.Fatalf("register NodeAgentStatus subscription: %v", err)
		}
		// WAITING_COMMIT holds an upgrade from an overlayfs release
		// until the running partition is committed.
		if err := zbootstatus.Register(psMgr); err != nil {
			log.Fatalf("register ZbootStatus subscription: %v", err)
		}
	}
	if err := encconfig.Register(psMgr); err != nil {
		log.Fatalf("register EdgeNodeClusterConfig subscription: %v", err)
	}
	if err := encstatus.Register(psMgr); err != nil {
		log.Fatalf("register EdgeNodeClusterStatus subscription: %v", err)
	}
	// kube-init publishes + subscribes to its own lifecycle topic
	// so cluster-config (and future) loops can wake event-driven
	// rather than polling state markers.
	if err := kubeinitstatus.RegisterPublisher(psMgr); err != nil {
		log.Fatalf("register KubeInitStatus publisher: %v", err)
	}
	if err := kubeinitstatus.RegisterSubscriber(psMgr); err != nil {
		log.Fatalf("register KubeInitStatus subscription: %v", err)
	}
	// Seed the published state from the on-disk marker before the
	// pubsub loop activates: a daemon restart with components
	// already initialized should observe the post-bootstrap phase
	// immediately, not poll for it.
	if initialized, _ := state.IsInitialized(); initialized {
		if err := kubeinitstatus.Publish(kubeinitstatus.KubeInitStatus{
			AllComponentsInitialized: true,
		}); err != nil {
			log.Fatalf("seed KubeInitStatus from marker: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Drive the pubsub event loop on its own goroutine. Returns
	// when ctx is cancelled (signal handler below). The Run loop
	// blocks until then; subscribers see deliveries as soon as
	// pillar has published.
	go func() {
		if err := psMgr.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("pubsub run loop exited unexpectedly: %v", err)
		}
	}()

	d := &daemon{
		installKubevirt: true,
		installCDI:      true,
		phase:           PhaseFirstBoot,
		backoff:         minBackoff,
		eventCh:         make(chan Event, 32),
		monRestartCh:    make(chan monitor.RestartReason, 4),
		psMgr:           psMgr,
		signals:         deploy.NewBus(),
		// Built here rather than on the way into STARTING_K3S so it is
		// never nil: a quorum recovery reaches CONFIGURING before k3s
		// has ever started, and both of its actions stop k3s first.
		// Construction allocates and nothing more; Start is what runs.
		supervisor:     k3s.NewSupervisor(),
		bootAt:         time.Now(),
		stateEnteredAt: time.Now(),
		// RegisterPublisher ran above, so transitions may publish
		// their status snapshots from the very first one.
		statusPublishReady: true,
	}

	initialized, err := state.IsInitialized()
	if err != nil {
		log.Printf("check initialized marker: %v (assuming first boot)", err)
	}
	if initialized {
		log.Printf("previous initialization found")
	} else {
		log.Printf("first boot — full initialization required")
		// Take the CPU loan for the whole first boot rather than just the
		// deploy: k3s unpack (INSTALLING) and the tarball imports
		// (IMPORTING) are decompression-heavy and run before DEPLOYING.
		// Restored on reaching RUNNING.
		if !role.IsWitness() {
			d.cpuLoan = prereqs.WidenEVECPUs()
		}
	}
	// Phase is recomputed inside the INIT goroutine after
	// RunAll, where we also handle the convert-to-single-node
	// case. Default to first-boot until then.

	d.enterStateFn = d.enterState
	d.startContainerdWatchdog = monitor.StartContainerdWatchdog
	d.containerdRunning = prereqs.ContainerdRunning
	d.containerdExited = prereqs.ContainerdExited
	d.prepareImages = func(ctx context.Context, committed bool) error {
		return images.Prepare(ctx, d.eveRelease, d.installKubevirt, committed, !d.k3sBase())
	}
	d.overlayfsLeft = func(ctx context.Context) (bool, error) {
		return images.OverlayfsSnapshotsLeft(ctx, state.ContainerdSocket)
	}
	d.appliedVsBuild = update.AppliedVersionCmp
	d.workExitBound = workExitTimeout
	d.stopK3s = d.supervisor.Stop
	d.copyPayload = func() (images.CopyResult, error) {
		return images.CopyPayloadLinks(images.KubeImagesDir)
	}
	d.removeSuperseded = func(ctx context.Context) (images.SupersedeResult, error) {
		return images.RemoveSupersededImages(ctx, state.ContainerdSocket)
	}
	d.k3sBase = func() bool {
		ct, err := k3s.GetClusterType()
		return err == nil && ct == k3s.ClusterTypeBase
	}
	d.startServices = d.startRunningServices
	d.run(ctx)
}

// ===========================================================================
// Main loop
// ===========================================================================

func (d *daemon) run(ctx context.Context) {
	d.rootCtx = ctx
	go d.signalForwarder(ctx)
	go d.listenSocket(ctx)

	// Cluster membership is the kube role's business. The witness joins
	// the cluster's etcd, not the cluster itself: it has no Kubernetes
	// Node object, never transitions between single and cluster mode,
	// and must never run the cluster-mode runner, which converts a node
	// by resetting /var/lib and rebooting.
	if !role.IsWitness() {
		// A join left in flight by the previous boot has to be picked
		// back up here: if it stays stuck the FSM never reaches
		// RUNNING, so the monitor that would otherwise drive it never
		// starts. No-op unless the marker is on disk.
		monitor.StartJoinWatchdog(ctx)

		// Let the readiness wait feed the join watchdog. Waiting for
		// kube-system pods after a join regularly outlasts the stall
		// limit, and every change in the ready count is proof the node
		// is converging rather than wedged.
		k3s.OnProgress = monitor.NoteJoinProgress
		// The same for the image migration in IMPORTING, which converts
		// every image of an overlayfs release and can outlast the limit
		// too.
		images.OnProgress = monitor.NoteJoinProgress

		// Cluster-config edges are watched for the daemon's whole life,
		// not just in RUNNING — a node that is not Ready still has to
		// obey a controller that adds or withdraws its cluster config.
		// The bridge that turns those signals into FSM events therefore
		// has to be equally long-lived.
		go d.bridgeMonitorRestarts(ctx)
		monitor.StartClusterConfigMonitor(ctx, d.monRestartCh)

		// Whether this node can still reach a quorum of its cluster is
		// reported to the controller by the node itself: the cluster-wide
		// report needs the very API that is gone when quorum is.
		go clusterconn.Run(ctx, d.clusterMembership, etcd.LocalStatus)
	} else {
		// The witness has its own, much smaller watch: whether it
		// should run at all, and which seed to join, both come from
		// EdgeNodeClusterStatus. Daemon-lifetime like the kube one,
		// because the witness spends most of its life parked in
		// WITNESS_IDLE, where it would otherwise never learn that it
		// has become the seed.
		go d.watchWitnessConfig(ctx)
	}

	d.stateMirrorCh = make(chan stateMirrorMsg, 1)
	go d.runStateMirror(ctx)

	d.transition(ctx, StateInit, "startup")

	for {
		select {
		case ev := <-d.eventCh:
			d.handleEvent(ctx, ev)
			if d.state == StateShuttingDown {
				return
			}
		case <-ctx.Done():
			d.transition(ctx, StateShuttingDown, "context-cancelled")
			return
		}
	}
}

// signalForwarder converts OS signals into FSM events.
func (d *daemon) signalForwarder(ctx context.Context) {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGTERM, syscall.SIGINT:
				d.eventCh <- Event{Type: EvSIGTERM, Detail: sig.String()}
			case syscall.SIGHUP:
				d.eventCh <- Event{Type: EvSIGHUP}
			}
		case <-ctx.Done():
			return
		}
	}
}

// ===========================================================================
// Event dispatch
// ===========================================================================

func (d *daemon) handleEvent(ctx context.Context, ev Event) {
	// Events that fire in every state.
	switch ev.Type {
	case EvSIGTERM, EvSocketStop:
		if d.state != StateShuttingDown {
			d.transition(ctx, StateShuttingDown, ev.Type.String())
		}
		return
	case EvSocketStatus:
		if ev.Reply != nil {
			ev.Reply <- d.statusString()
		}
		return
	case EvPrepareReboot:
		d.requestPrepareReboot(ctx, ev.Reply)
		return
	case EvSupersedeDone:
		d.removingSuperseded = false
		switch {
		case ev.Err != nil:
			// Tried again at the next health tick.
		case ev.InUse:
			d.supersedeRetryAt = time.Now().Add(passRetryInterval)
		default:
			d.supersededRemoved = true
		}
		return
	case EvRetry:
		if d.state == StatePreparingReboot {
			// A retry the state it left had scheduled: this one's work
			// runs once.
			return
		}
		log.Printf("retrying state %s", d.state)
		d.enterStateFn(ctx)
		return
	case EvQuorumRecovery:
		// Handled in every state: a node that lost quorum never reaches
		// RUNNING (its k3s never serves, or crash-loops), so queueing
		// would defer the recovery forever. It is decided in CONFIGURING,
		// reached through the ordinary restart path (stop k3s, pre-restart
		// hooks, re-render the config).
		//
		// Before CONFIGURING, the bring-up gets there on its own; acting
		// earlier would skip STARTING_CTRD and leave the node without
		// containerd. Relies on the states' bring-up order
		// (TestBringUpStatesPrecedeConfiguring). States that own the
		// supervisor queue it instead.
		if d.state < StateConfiguring {
			log.Printf("quorum recovery deferred to CONFIGURING (in %s)", d.state)
			return
		}
		if d.state == StatePreparingReboot {
			// The monitor evaluates the recovery again after the reboot.
			log.Printf("quorum recovery not started: preparing to reboot")
			return
		}
		if d.state != StateQuorumRecovery && d.state != StateClusterTransition &&
			d.state != StateShuttingDown {
			d.restartReason = restartQuorumRecovery
			d.backoff = minBackoff
			d.transition(ctx, StateStoppingK3s, "quorum-recovery")
			return
		}
		if d.state == StateQuorumRecovery {
			// The monitor sees the intent on disk while the action runs.
			// Queued, it would restart k3s once more after the recovery,
			// whose way out through CONFIGURING decides again anyway.
			return
		}
		d.queueRestart(restartQuorumRecovery)
		return
	case EvClusterToSingle:
		// Handled here rather than per-state because it must not wait
		// for RUNNING. Withdrawing the cluster config makes EVE drop
		// the node's cluster IP, which takes k3s down; a node still
		// working towards Ready when that lands never gets there, so
		// deferring the request to RUNNING defers it forever. The
		// runner needs nothing from k3s — it marks
		// ConvertToSingleNode and reboots into the /var/lib reset.
		// CLUSTER_TRANSITION is the exception: its handler queues the
		// request rather than re-entering itself mid-transition, unless
		// the transition in flight is a join, see below.
		if d.state == StateQuorumRecovery {
			// Converting would reboot into a /var/lib reset mid-recovery.
			// Remembered rather than queued, so a later higher-priority
			// restart cannot drop it: the controller signals it once.
			// Applied when the attempt ends, whether it succeeds or not.
			log.Printf("cluster-to-single deferred: a quorum recovery is in progress")
			d.deferredClusterToSingle = true
			return
		}
		if d.state == StatePreparingReboot && d.prepareResult == "" {
			// Remembered for the same reason, and applied once the
			// preparation has answered.
			log.Printf("cluster-to-single deferred: preparing to reboot")
			d.deferredClusterToSingle = true
			return
		}
		if d.state != StateClusterTransition && d.state != StateShuttingDown {
			d.restartReason = restartClusterToSingle
			d.backoff = minBackoff
			d.transition(ctx, StateClusterTransition, "cluster-to-single")
			return
		}
		if d.state == StateClusterTransition && d.restartReason == restartSingleToCluster {
			// The cluster was withdrawn mid-transition. Queued, the
			// request would only run once the transition succeeds, which
			// it never does without the cluster, and a later cluster
			// would be left by the stale request right after joining
			// it. Cancel now: the cleanup restores the state from before
			// the transition, so stopping midway is safe.
			log.Printf("cluster config withdrawn during single-to-cluster — " +
				"cancelling it for cluster-to-single")
			if d.pendingRestart != nil && *d.pendingRestart == restartClusterToSingle {
				d.pendingRestart = nil
			}
			d.restartReason = restartClusterToSingle
			d.backoff = minBackoff
			d.transition(ctx, StateClusterTransition, "cluster-to-single/transition-cancelled")
			return
		}
	}

	switch d.state {
	case StateInit:
		d.handleInit(ctx, ev)
	case StateInstalling:
		d.handleInstalling(ctx, ev)
	case StateStartingCtrd:
		d.handleStartingCtrd(ctx, ev)
	case StateWaitingCommit:
		d.handleWaitingCommit(ctx, ev)
	case StateConfiguring:
		d.handleConfiguring(ctx, ev)
	case StateStartingK3s:
		d.handleStartingK3s(ctx, ev)
	case StateImporting:
		d.handleImporting(ctx, ev)
	case StateWaitK3sReady:
		d.handleWaitK3sReady(ctx, ev)
	case StateDeploying:
		d.handleDeploying(ctx, ev)
	case StateWaitUpgrade:
		d.handleWaitUpgrade(ctx, ev)
	case StateSnapshot:
		d.handleSnapshot(ctx, ev)
	case StateRunning:
		d.handleRunning(ctx, ev)
	case StateBackoff:
		d.handleBackoff(ctx, ev)
	case StateStoppingK3s:
		d.handleStoppingK3s(ctx, ev)
	case StateRunningHooks:
		d.handleRunningHooks(ctx, ev)
	case StateClusterTransition:
		d.handleClusterTransition(ctx, ev)
	case StateWitnessIdle:
		d.handleWitnessIdle(ctx, ev)
	case StateQuorumRecovery:
		d.handleQuorumRecovery(ctx, ev)
	case StatePreparingReboot:
		d.handlePreparingReboot(ctx, ev)
	case StateShuttingDown:
		// absorb everything
	}
}

// ===========================================================================
// State handlers
// ===========================================================================

func (d *daemon) handleInit(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvPrereqsDone:
		if d.initRes != nil {
			d.deviceName = d.initRes.deviceName
			d.uuid = d.initRes.uuid
			d.eveRelease = d.initRes.eveRelease
			d.installKubevirt = d.initRes.installKubevirt
			d.installCDI = d.initRes.installCDI
			d.phase = d.initRes.phase
			d.initRes = nil
		}
		d.transition(ctx, StateInstalling, "prereqs-done")

	case EvError:
		d.lastError = ev.Err
		log.Printf("INIT error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleInstalling(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvInstallDone:
		if role.IsWitness() {
			// No user containerd: with --disable-agent there is no
			// kubelet, so nothing ever dials a CRI socket.
			d.transition(ctx, StateConfiguring, "install-done")
			return
		}
		d.transition(ctx, StateStartingCtrd, "install-done")
	case EvError:
		d.lastError = ev.Err
		log.Printf("INSTALLING error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)
	case EvSocketRestart, EvSIGHUP:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleStartingCtrd(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvContainerdReady:
		d.startContainerdWatchdog(d.rootCtx)
		d.transition(ctx, StateWaitingCommit, "containerd-ready")
	case EvError:
		d.lastError = ev.Err
		log.Printf("STARTING_CTRD error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)
	case EvSocketRestart, EvSIGHUP:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleWaitingCommit(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvCommitWaitDone:
		d.transition(ctx, StateConfiguring, "commit-wait-done")

	case EvError:
		// The worker returns an error only with the user containerd gone:
		// it could not read whether overlayfs snapshots are left, or the
		// containerd exited during the hold. It holds through any other
		// failure. Only STARTING_CTRD starts containerd before RUNNING,
		// and it leads back here.
		d.lastError = ev.Err
		if !d.containerdRunning() {
			log.Printf("WAITING_COMMIT error: %v — user containerd is not running, starting it", ev.Err)
			d.transition(ctx, StateStartingCtrd, "containerd-not-running")
			return
		}
		d.logRetryOnce("WAITING_COMMIT", ev.Err)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		// The wait can last the update test window: keep what arrives.
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleConfiguring(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvError:
		// Not an error: no witness is wanted here. Every device that
		// is not the seed sits in this state, as does every device in
		// a cluster with no witness configured.
		if errors.Is(ev.Err, witness.ErrNotWanted) {
			d.lastError = nil
			d.transition(ctx, StateWitnessIdle, "witness-not-wanted")
			return
		}
		d.lastError = ev.Err
		d.logRetryOnce("CONFIGURING", ev.Err)
		d.retryCurrentState(ctx)

	case EvConfigureDone:
		// Checked here because CONFIGURING is on every path to
		// STARTING_K3S, including a cold boot. A node whose cluster
		// lost quorum never reaches RUNNING, so anything hung off the
		// steady state would never run on the node that needs it most.
		if act, err := d.pendingRecovery(); err != nil {
			d.lastError = err
			log.Printf("CONFIGURING: recovery check: %v — retrying in %v",
				err, errorRetryDelay)
			d.retryCurrentState(ctx)
			return
		} else if act != quorum.ActionNone {
			d.transition(ctx, StateQuorumRecovery, "recovery/"+act.String())
			return
		}
		if role.IsWitness() {
			// No IMPORTING: with --disable-agent there is no kubelet
			// to use the images.
			d.transition(ctx, StateStartingK3s, "configure-done")
			return
		}
		d.transition(ctx, StateImporting, "configure-done")

	case EvSocketRestart, EvSIGHUP:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleStartingK3s(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvInstallDone:
		// The swapped binary is unpacked; start k3s now.
		d.enterStateFn(ctx)

	case EvK3sStarted:
		d.k3sStartedAt = time.Now()
		d.lastError = nil
		if role.IsWitness() {
			// Skips DEPLOYING/SNAPSHOT (no components), but still
			// goes via WAIT_K3S_READY: a witness whose k3s is up but
			// has not joined contributes no vote, and k3s stays
			// running when a join fails.
			witnessstatus.SetState(types.WitnessEtcdStateJoining, d.witnessIP)
			d.transition(ctx, StateWaitK3sReady, "k3s-started")
			return
		}
		// Every phase reaches RUNNING via WaitK3sReady (never
		// directly) because EvK3sStarted only proves the
		// kubeconfig file appeared — k3s writes it before the
		// API listener is up. Going via WaitK3sReady forces a
		// real round-trip before enterRunning spawns goroutines
		// that will call kubectl.
		d.transition(ctx, StateWaitK3sReady, "k3s-started")

	case EvK3sExited:
		d.lastError = ev.Err
		log.Printf("k3s exited during startup: %v", ev.Err)
		d.reportWitnessK3sExit(ev.Err)
		d.computeBackoff()
		d.transition(ctx, StateBackoff, "k3s-exited-during-start")

	case EvError:
		d.lastError = ev.Err
		log.Printf("STARTING_K3S error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleImporting(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvImagesDone:
		d.transition(ctx, StateStartingK3s, "images-done")

	case EvError:
		if errors.Is(ev.Err, errHoldForCommit) {
			log.Printf("IMPORTING: %v — back to WAITING_COMMIT", ev.Err)
			d.transition(ctx, StateWaitingCommit, "hold-for-commit")
			return
		}
		d.lastError = ev.Err
		// Only STARTING_CTRD starts the user containerd before RUNNING,
		// so a retry here would fail on a dead one forever.
		if !d.containerdRunning() {
			log.Printf("IMPORTING error: %v — user containerd is not running, starting it", ev.Err)
			d.transition(ctx, StateStartingCtrd, "containerd-not-running")
			return
		}
		log.Printf("IMPORTING error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

// reportWitnessK3sExit publishes an unexpected k3s exit as the witness's
// error. The next start clears it by publishing the joining state.
func (d *daemon) reportWitnessK3sExit(err error) {
	if !role.IsWitness() {
		return
	}
	if err == nil {
		err = errors.New("k3s exited unexpectedly")
	}
	witnessstatus.SetError(fmt.Errorf("k3s exited: %w", err), d.witnessIP)
}

func (d *daemon) handleWaitK3sReady(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvK3sReady:
		// Bootstrap the k8s client-go bundle on both branches so
		// steady-state monitor goroutines (which skip DEPLOYING)
		// still have kubeclient.Default() available. Not for the
		// witness: it is built from the kubeconfig the witness has no
		// apiserver to write, and nothing in that role speaks to a
		// kube API.
		if !role.IsWitness() {
			if err := d.initKubeclient(); err != nil {
				d.lastError = err
				log.Printf("WAIT_K3S_READY: kubeclient init failed: %v", err)
				d.retryCurrentState(ctx)
				return
			}
		} else {
			witnessstatus.SetState(types.WitnessEtcdStateJoined, d.witnessIP)
		}
		switch {
		case d.phase == PhaseFirstBoot:
			d.transition(ctx, StateDeploying, "k3s-ready/first-boot")
		case d.componentPassPending():
			d.transition(ctx, StateWaitUpgrade, "k3s-ready/update-pending")
		default:
			d.transition(ctx, StateRunning, "k3s-ready/skip-deploy")
		}

	case EvK3sExited:
		d.lastError = ev.Err
		log.Printf("k3s died while waiting for readiness: %v", ev.Err)
		d.reportWitnessK3sExit(ev.Err)
		d.computeBackoff()
		d.transition(ctx, StateBackoff, "k3s-exited-during-ready-wait")

	case EvError:
		d.lastError = ev.Err
		if role.IsWitness() {
			witnessstatus.SetError(ev.Err, d.witnessIP)
		}
		log.Printf("WAIT_K3S_READY error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		if role.IsWitness() {
			// Queued, this would wait for RUNNING, which a witness whose
			// seed has moved never reaches: the join keeps timing out
			// against the old seed. Re-run CONFIGURING now so it follows
			// the new seed, or parks if it is no longer wanted.
			d.restartReason = restartForEvent(ev.Type)
			d.backoff = minBackoff
			d.transition(ctx, StateStoppingK3s, "witness-restart-while-joining")
			return
		}
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleDeploying(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvDeployDone:
		// Clear lastError so the status socket doesn't show a
		// stale DEPLOYING-retry error after a successful pass.
		// Phase stays PhaseFirstBoot until the snapshot is on disk;
		// SNAPSHOT flips it so the k3s restart it performs routes
		// straight to RUNNING instead of re-entering DEPLOYING.
		d.lastError = nil
		d.transition(ctx, StateSnapshot, "deploy-done")

	case EvK3sExited:
		d.lastError = ev.Err
		log.Printf("k3s died during component deployment: %v", ev.Err)
		d.computeBackoff()
		d.transition(ctx, StateBackoff, "k3s-exited-during-deploy")

	case EvError:
		d.lastError = ev.Err
		log.Printf("DEPLOYING error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

// deferPass leaves WAIT_UPGRADE for RUNNING with the pass deferred,
// pillar's gate open. RUNNING brings the pass back once it could start.
func (d *daemon) deferPass(ctx context.Context, err error) {
	d.updateState = updateStateDeferred
	d.updateError = err.Error()
	d.lastPassTry = time.Now()
	d.transition(ctx, StateRunning, "update-deferred")
}

// passRetryDue reports whether the health worker should ask if a
// pending pass can start, at most once per passRetryInterval since the
// pass last ran or was last asked about.
func (d *daemon) passRetryDue() bool {
	if !d.componentPassPending() || time.Since(d.lastPassTry) < passRetryInterval {
		return false
	}
	d.lastPassTry = time.Now()
	return true
}

// k3sSwapDue reports whether a k3s version change deferred for the
// EVE image commit can be made now.
func k3sSwapDue() bool {
	return update.K3sSwapDeferred() && !nodeagentstatus.ImageUnderTest()
}

// componentPassPending reports whether WAIT_UPGRADE has work to run
// before RUNNING: a due k3s swap, on any cluster type, or this boot's
// component update pass. Only replicated clusters have the latter, as
// in the health worker, and a pass that already failed in this process
// is not pending: it is not retried.
func (d *daemon) componentPassPending() bool {
	if d.passPendingFn != nil {
		return d.passPendingFn()
	}
	if k3sSwapDue() {
		return true
	}
	if d.kc == nil || d.updateState == updateStateFailed {
		return false
	}
	ct, err := k3s.GetClusterType()
	if err != nil {
		log.Printf("WARNING: get cluster type: %v", err)
		return false
	}
	return ct == k3s.ClusterTypeReplicated && update.ComponentPassPending()
}

// errK3sSwapRestart is returned by workUpgrade after it stopped k3s to
// swap its binary, so WAIT_UPGRADE starts k3s again.
var errK3sSwapRestart = errors.New("k3s stopped for its binary swap, restarting it")

// swapStopper marks the k3s stop of a binary swap as planned before
// it stops the supervisor.
type swapStopper struct{ d *daemon }

func (s swapStopper) Stop() error {
	s.d.k3sSwapStop.Store(true)
	return s.d.supervisor.Stop()
}

// workUpgrade runs the k3s version check and then the component
// update pass. They share a state because a k3s update has to finish,
// k3s restart included, before the components are touched.
func (d *daemon) workUpgrade(workCtx context.Context) error {
	var sup update.Stopper
	if d.supervisor != nil {
		sup = swapStopper{d}
	}
	swapOnly := update.K3sSwapDeferred()
	if swapOnly {
		ct, err := k3s.GetClusterType()
		swapOnly = err != nil || ct != k3s.ClusterTypeReplicated
	}
	_, err := update.CheckNodeComponents(workCtx, sup)
	if d.k3sSwapStop.Load() {
		// k3s was stopped for the swap: start it again whether or
		// not the new binary went in. A failed swap is retried when
		// k3s is ready and the pass comes back here.
		if err != nil {
			return fmt.Errorf("%w: %w", errK3sSwapRestart, err)
		}
		return errK3sSwapRestart
	}
	if err != nil {
		return fmt.Errorf("k3s version check: %w", err)
	}
	if swapOnly {
		return nil
	}
	if err := update.PassGate(workCtx); err != nil {
		return err
	}
	return update.CheckClusterComponents(workCtx)
}

func (d *daemon) handleWaitUpgrade(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvUpgradeDone:
		d.lastError = nil
		d.updateState = updateStateCompleted
		d.updateError = ""
		d.transition(ctx, StateRunning, "update-done")

	case EvK3sExited:
		if d.k3sSwapStop.Load() {
			log.Printf("k3s stopped for its binary swap: %v", ev.Err)
			return
		}
		d.lastError = ev.Err
		log.Printf("k3s exited during the component update pass: %v", ev.Err)
		d.computeBackoff()
		d.transition(ctx, StateBackoff, "k3s-exited-during-update")

	case EvError:
		if errors.Is(ev.Err, errK3sSwapRestart) {
			d.k3sSwapStop.Store(false)
			log.Printf("WAIT_UPGRADE: %v", ev.Err)
			d.transition(ctx, StateStartingK3s, "k3s-swapped")
			return
		}
		d.lastError = ev.Err
		if errors.Is(ev.Err, update.ErrUpdateFailed) {
			// Not retried for this build. Go on to RUNNING so the
			// node keeps serving whatever state the components are
			// in; the failure stays visible in the status.
			log.Printf("WAIT_UPGRADE failed: %v", ev.Err)
			d.updateState = updateStateFailed
			d.updateError = ev.Err.Error()
			d.transition(ctx, StateRunning, "update-failed")
			return
		}
		if errors.Is(ev.Err, update.ErrUpdateDeferred) {
			// Nothing was changed. Go on to RUNNING rather than keep
			// pillar waiting; RUNNING brings the pass back here once
			// it can start.
			log.Printf("WAIT_UPGRADE deferred: %v", ev.Err)
			d.deferPass(ctx, ev.Err)
			return
		}
		d.waitUpgradeErrors++
		if d.waitUpgradeErrors >= waitUpgradeErrorLimit {
			log.Printf("WAIT_UPGRADE error %d times, deferring: %v",
				d.waitUpgradeErrors, ev.Err)
			d.deferPass(ctx, ev.Err)
			return
		}
		log.Printf("WAIT_UPGRADE error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleRunning(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvK3sExited:
		d.lastError = ev.Err
		if ev.Err != nil {
			log.Printf("k3s exited: %v", ev.Err)
		} else {
			log.Printf("k3s exited cleanly (unexpected in RUNNING)")
		}
		d.reportWitnessK3sExit(ev.Err)
		d.restartCount++
		monitor.SaveCrashLog(d.restartCount)
		d.computeBackoff()
		d.transition(ctx, StateBackoff, "k3s-crashed")

	case EvSocketRestart:
		d.restartReason = restartSocket
		d.backoff = minBackoff
		d.transition(ctx, StateStoppingK3s, "socket-restart")

	case EvSIGHUP:
		d.restartReason = restartSIGHUP
		d.backoff = minBackoff
		d.transition(ctx, StateStoppingK3s, "SIGHUP")

	case EvConfigChange:
		d.restartReason = restartConfigChange
		d.backoff = minBackoff
		d.transition(ctx, StateStoppingK3s, "config-change")

	case EvClusterRecycle:
		d.restartReason = restartFullRecycle
		d.backoff = minBackoff
		d.transition(ctx, StateStoppingK3s, "cluster-recycle")

	case EvSingleToCluster:
		// The clustermode runner drives Stop and RunHooks itself
		// (token rotation must happen while k3s is still
		// running), so we bypass STOPPING_K3S/RUNNING_HOOKS.
		d.restartReason = restartSingleToCluster
		d.backoff = minBackoff
		d.transition(ctx, StateClusterTransition, "single-to-cluster")

	// EvClusterToSingle is intercepted in handleEvent for every state,
	// this one included.

	case EvHealthTick:
		d.maybeRemoveSuperseded()
		if d.mon == nil {
			break
		}
		if d.healthInflight {
			log.Printf("health worker still running, skipping tick")
			break
		}
		d.healthInflight = true
		tryPass := d.passRetryDue()
		// Snapshot mon and supervisor at spawn time so the
		// worker has stable references — leaving RUNNING nils
		// d.mon, and racing reads from the worker would either
		// nil-deref or trip the race detector.
		finish := d.trackWork("health check")
		go func(ctx context.Context, mon *monitor.Monitor, sup *k3s.Supervisor) {
			defer finish()
			d.runHealthWorker(ctx, mon, sup, tryPass)
		}(d.runningCtx, d.mon, d.supervisor)

	case EvHealthDone:
		d.healthInflight = false

	case EvUpdateRetry:
		if d.componentPassPending() {
			d.transition(ctx, StateWaitUpgrade, "update-retry")
		}

	case EvError:
		d.lastError = ev.Err
		log.Printf("RUNNING error: %v (non-fatal)", ev.Err)
	}
}

func (d *daemon) handleBackoff(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvBackoffExpired:
		d.phase = PhaseSteady
		d.transition(ctx, StateStartingK3s, "backoff-expired")

	case EvSocketRestart:
		d.stopBackoffTimer()
		d.restartReason = restartSocket
		d.backoff = minBackoff
		d.restartCount++
		// k3s is already dead in BACKOFF; skip STOPPING_K3S.
		d.transition(ctx, StateRunningHooks, "socket-restart-during-backoff")

	case EvSIGHUP:
		d.stopBackoffTimer()
		d.restartReason = restartSIGHUP
		d.backoff = minBackoff
		d.transition(ctx, StateRunningHooks, "SIGHUP-during-backoff")

	case EvConfigChange:
		d.stopBackoffTimer()
		d.restartReason = restartConfigChange
		d.backoff = minBackoff
		d.transition(ctx, StateRunningHooks, "config-change-during-backoff")

	case EvClusterRecycle:
		d.stopBackoffTimer()
		d.restartReason = restartFullRecycle
		d.backoff = minBackoff
		d.phase = PhaseRecycle
		d.transition(ctx, StateRunningHooks, "cluster-recycle-during-backoff")

	case EvK3sExited:
		// k3s may have been partially alive; absorb.
		log.Printf("absorbed EvK3sExited in BACKOFF (err=%v)", ev.Err)

	case EvError:
		d.lastError = ev.Err
		log.Printf("BACKOFF error: %v (ignored)", ev.Err)
	}
}

// handleSnapshot drives the quiesce-snapshot-restart sequence that ends
// first-boot initialization.
//
// This build resets /var/lib on a cluster→single conversion and never
// reads the snapshot. It is still taken, best effort, for an older EVE
// image the device may fall back to, whose conversion restores it.
func (d *daemon) handleSnapshot(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvK3sExited:
		// No longer expected: the snapshot runs against a live k3s, so
		// an exit here is a genuine failure rather than one we asked
		// for. Absorbed anyway — the WaitK3sReady below is what
		// notices a dead k3s and routes to BACKOFF, and killing the
		// snapshot on a spurious exit would lose the rollback point.
		log.Printf("absorbed EvK3sExited during SNAPSHOT")

	case EvSnapshotDone:
		// k3s was never stopped, so there is nothing to restart.
		// PhaseSteady + WaitK3sReady confirms the API is still serving
		// and routes to RUNNING instead of back into DEPLOYING; against
		// a healthy k3s that check returns nearly instantly.
		d.lastError = nil
		d.phase = PhaseSteady
		d.transition(ctx, StateWaitK3sReady, "snapshot-done")

	case EvError:
		// Only the first-boot markers fail the step; the snapshot
		// itself is best effort. Retrying re-enters this state.
		d.lastError = ev.Err
		log.Printf("SNAPSHOT error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

// snapshotQuiesceBudget caps how long SNAPSHOT waits for in-flight
// BestEffort retries before stopping k3s anyway. Sized above a cold
// Longhorn pull so the common case converges first, and well below any
// operator-visible boot expectation.
const snapshotQuiesceBudget = 10 * time.Minute

// enterSnapshot stops k3s so the snapshot sees a datastore at rest.
//
// ErrPortsStillBound is tolerated here, unlike on the restart paths. All
// this state needs is that nothing is writing to the datastore, and the
// process has exited by the time Stop reports that. The ports linger
// because a just-finished deploy leaves many established API
// connections whose sockets sit in TIME_WAIT past Stop's budget —
// failing on it would spend an error and a retry cycle on every first
// boot, and the copy that follows takes far longer than the ports need
// to clear before k3s is restarted.
func (d *daemon) enterSnapshot(ctx context.Context) {
	log.Printf("SNAPSHOT — saving /var/lib state (k3s keeps running)")
	d.startAsync(ctx, func(asyncCtx context.Context) error {
		// Wait, bounded, for BestEffort retries to settle before
		// capturing the tree. Reaching this state means every component
		// either converged or was best-effort'd past, so work can still
		// be in flight, and a component still reconciling would be
		// snapshotted half-deployed — which is what an older image's
		// cluster→single conversion would then restore. Never wait
		// indefinitely: a genuinely wedged component must not block the
		// snapshot.
		if err := components.AwaitRetriesQuiescent(asyncCtx, snapshotQuiesceBudget); err != nil {
			log.Printf("SNAPSHOT: %v — proceeding anyway", err)
		}
		return d.workSnapshot(asyncCtx)
	}, EvSnapshotDone)
}

// workSnapshot flushes, snapshots /var/lib and writes the first-boot
// markers. Runs with k3s stopped.
func (d *daemon) workSnapshot(_ context.Context) error {
	// Durability of what k3s has written so far. The datastore copy
	// does not rely on this — VACUUM INTO is consistent against a live
	// writer — but the flat files in the snapshot are copied directly.
	unix.Sync()

	log.Printf("saving /var/lib snapshot")
	if err := state.SaveVarLib(); err != nil {
		log.Printf("WARNING: save /var/lib snapshot, kept only for an older "+
			"image's cluster→single conversion: %v", err)
	}

	// Written after the snapshot, so the restored tree looks
	// "components installed, not yet initialized" and the post-restore
	// boot re-runs an idempotent deploy. Same order as the shell.
	if err := state.MarkInitialized(); err != nil {
		return fmt.Errorf("mark initialized: %w", err)
	}
	publishInitialized()
	if err := state.Mark(state.NodeLabelsInitialized); err != nil {
		log.Printf("WARNING: mark node labels initialized: %v", err)
	}
	log.Printf("first-time initialization complete")
	return nil
}

func (d *daemon) handleStoppingK3s(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvStopDone:
		reason := d.restartReason
		switch {
		case reason == restartFullRecycle:
			d.phase = PhaseRecycle
			d.transition(ctx, StateRunningHooks, "stop-done/recycle")
		case needsHooks(reason):
			d.transition(ctx, StateRunningHooks, "stop-done/hooks-needed")
		default:
			// Crash-style restart: no hooks.
			d.phase = PhaseSteady
			d.transition(ctx, StateStartingK3s, "stop-done/no-hooks")
		}

	case EvK3sExited:
		// k3s died while we were trying to stop it — absorb.
		// The Stop goroutine will still send EvStopDone after
		// cleanup completes.
		log.Printf("absorbed EvK3sExited during STOPPING_K3S")

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))

	case EvError:
		d.lastError = ev.Err
		log.Printf("STOPPING_K3S error: %v — retrying stop", ev.Err)
		d.retryCurrentState(ctx)
	}
}

// handleClusterTransition is entered only from RUNNING via
// EvSingleToCluster or EvClusterToSingle. The async worker drives
// the supervisor itself, so on EvTransitionDone we go straight to
// StartingK3s with PhaseRecycle. The cluster→single path reboots
// inside the runner and does not return.
func (d *daemon) handleClusterTransition(ctx context.Context, ev Event) {
	if (ev.Type == EvTransitionDone || ev.Type == EvError) && ev.Seq != d.asyncSeq {
		log.Printf("CLUSTER_TRANSITION: dropped %s from a cancelled worker", ev.Type)
		return
	}
	switch ev.Type {
	case EvTransitionDone:
		d.setTransitionStep("")
		d.restartCount = 0
		d.phase = PhaseRecycle
		// The runner has just written the join marker (non-bootstrap
		// only). rootCtx, not ctx: the watchdog has to outlive every
		// state the FSM passes through from here.
		// A join is its own episode, so the furthest-stage mark starts
		// over here. It is a high-water mark, and first boot has
		// already climbed it to SNAPSHOT by the time a transition runs
		// — leaving it set means every stage of the join that follows
		// (STARTING_K3S, IMPORTING, WAIT_K3S_READY) ranks below the
		// mark, records no progress, and the watchdog reboots a
		// perfectly healthy node at the stall limit. That is what
		// happened to edge-dev2 on 2026-08-02, twice.
		d.joinStageReached = 0
		monitor.StartJoinWatchdog(d.rootCtx)
		d.transition(ctx, StateStartingK3s, "transition-done/recycle")

	case EvK3sExited:
		// Expected: the runner called Stop itself.
		log.Printf("absorbed EvK3sExited during CLUSTER_TRANSITION")

	case EvError:
		// Retry the transition, never fall through to another state.
		//
		// The steps run in a fixed order and later ones undo the
		// assumptions of earlier ones: discard-cluster-state sits behind
		// multus-reset and stop-k3s. Leaving CLUSTER_TRANSITION on a
		// failure means those steps never run while the
		// edge-node-cluster-mode marker is already set, so the next
		// state writes a join config and starts k3s against the
		// single-node CA. That crash-loops forever on
		// "certificate signed by unknown authority" — a transient,
		// correctly-retried step failure turned into a bricked node
		// (observed 2026-08-02, multus-reset losing a CRD race).
		//
		// The steps are idempotent, so re-running the sequence from
		// the top is safe and is the only exit that cannot leave the
		// node half-transitioned. A genuinely stuck transition is
		// bounded by the join watchdog, which reboots after five
		// minutes and gives up after three attempts.
		d.lastError = ev.Err
		failedStep := d.getTransitionStep()
		d.setTransitionStep("")
		log.Printf("CLUSTER_TRANSITION error at step %q: %v — retrying the transition in %v",
			failedStep, ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange,
		EvClusterRecycle, EvSingleToCluster, EvClusterToSingle:
		// Do not interrupt a transition in flight — queue it.
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) handleRunningHooks(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvHooksDone:
		d.hookResults = ev.HookResults
		reason := d.restartReason
		if role.IsWitness() {
			// Always re-render: the witness's join parameters follow
			// the seed, so a restart triggered by a config change must
			// not reuse the drop-ins written for the previous one.
			// Rendering is a few file writes.
			d.phase = PhaseSteady
			d.transition(ctx, StateConfiguring, "hooks-done")
		} else if reason == restartFullRecycle || reason == restartQuorumRecovery {
			d.phase = PhaseRecycle
			d.transition(ctx, StateConfiguring, "hooks-done/recycle")
		} else {
			d.phase = PhaseSteady
			d.transition(ctx, StateStartingK3s, "hooks-done/restart")
		}

	case EvHooksFailed:
		// A hook under hooks.d/required/ declares that k3s must not run
		// without whatever it installs — an RT profile change whose
		// cache repartition failed would otherwise start k3s against
		// stale configuration. Back off and retry the whole restart,
		// which re-runs the hook. Hooks outside that directory keep the
		// log-and-continue behaviour handled by EvError below.
		d.hookResults = ev.HookResults
		var failed []string
		for _, r := range ev.HookResults {
			if r.Required && r.Err != nil {
				failed = append(failed, fmt.Sprintf("%s (exit %d)", r.Name, r.ExitCode))
			}
		}
		d.lastError = fmt.Errorf("required hook(s) failed: %s",
			strings.Join(failed, ", "))
		log.Printf("RUNNING_HOOKS: %v — NOT starting k3s", d.lastError)
		d.transition(ctx, StateBackoff, "hooks-failed/required")

	case EvError:
		// Hook errors are logged and we restart anyway: a hook
		// is operator-defined, and refusing to restart on a hook
		// failure traps a misconfigured device in a broken
		// state until manual intervention. Hooks that must succeed
		// opt in via hooks.d/required/ and surface as EvHooksFailed.
		d.lastError = ev.Err
		log.Printf("RUNNING_HOOKS error: %v — proceeding with restart", ev.Err)
		d.phase = PhaseSteady
		d.transition(ctx, StateStartingK3s, "hooks-error/proceeding")

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		d.queueRestart(restartForEvent(ev.Type))
	}
}

// ===========================================================================
// State transitions
// ===========================================================================

// transition moves the FSM from the current state to newState. It
// cancels in-flight async work, cleans up state-specific
// resources, logs the transition, and invokes enterStateFn.
func (d *daemon) transition(ctx context.Context, newState State, reason string) {
	oldState := d.state
	d.lastRetryLogged = ""

	if d.cancelWork != nil {
		d.cancelWork()
		d.cancelWork = nil
	}

	// Cancel the k3s exit watcher when intentionally stopping k3s
	// so we don't see a spurious EvK3sExited racing the stop
	// completion.
	if newState == StateStoppingK3s || newState == StateShuttingDown ||
		newState == StatePreparingReboot {
		d.cancelExitWatcher()
	}

	if oldState == StateRunning && newState != StateRunning {
		if d.cancelRunning != nil {
			d.cancelRunning()
			d.cancelRunning = nil
		}
		d.stopHealthTicker()
		d.stopMonitor()
		// A health worker in flight will still post EvHealthDone,
		// but the new state's handler doesn't consume it. Reset
		// the gate so the next entry into RUNNING isn't stuck
		// dropping every EvHealthTick. The superseded-image removal,
		// cancelled with runningCtx, may not report at all.
		d.healthInflight = false
		d.removingSuperseded = false
	}

	if oldState == StateBackoff && newState != StateBackoff {
		d.stopBackoffTimer()
	}

	switch newState {
	case StateWaitUpgrade:
		// Entered again from RUNNING to retry a pass, this closes
		// pillar's gate for as long as the pass runs.
		d.componentsReady = false
		d.updateState = updateStateInProgress
		d.updateError = ""
		d.lastPassTry = time.Now()
		d.waitUpgradeErrors = 0
		d.k3sSwapStop.Store(false)
	case StateRunning:
		// Reaching RUNNING means the component pass for this boot is
		// over, deferred or not needed. Only a pass retried from
		// RUNNING through WAIT_UPGRADE clears it again. A failed pass
		// leaves it unset and says so in the update state.
		if d.updateState != updateStateFailed {
			d.componentsReady = true
		}
	}

	now := time.Now()
	log.Printf("%s → %s (reason: %s, %s took %s, boot+%s)",
		oldState, newState, reason, oldState,
		now.Sub(d.stateEnteredAt).Round(time.Second),
		now.Sub(d.bootAt).Round(time.Second))
	d.stateEnteredAt = now
	d.state = newState
	d.updateLeavingCluster()
	d.noteJoinProgress(newState)
	// Publish before running the entry action: the entry action can
	// block for minutes (image import, readiness waits), and the whole
	// point is that an observer sees which state the node is stuck in
	// while it is stuck, not afterwards.
	d.publishStatus()
	d.mirrorState(newState)
	d.enterStateFn(ctx)
}

// joinStageRank orders the states a joining node passes through, so the
// join watchdog can tell "advancing slowly" from "wedged". Only the
// forward path is ranked; BACKOFF, STOPPING_K3S and friends are 0
// because revisiting them is not progress — a crash-looping node cycles
// STARTING_K3S → WAIT_K3S_READY → BACKOFF indefinitely and must not
// keep the watchdog fed.
func joinStageRank(s State) int {
	switch s {
	case StateImporting:
		return 1
	case StateStartingK3s:
		return 2
	case StateWaitK3sReady:
		return 3
	case StateDeploying, StateWaitUpgrade:
		return 4
	case StateSnapshot:
		return 5
	case StateRunning:
		return 6
	default:
		return 0
	}
}

// noteJoinProgress reports forward movement to the join watchdog, and
// the arrival at RUNNING as outright success.
//
// Reaching RUNNING means WaitReady returned, which subsumes "this node
// is registered and Ready in the cluster" — so it is the join-completed
// event, known locally and without an API call. Asking the cluster for
// a node count instead needs a kubeclient that does not exist until
// EvK3sReady, which is why the previous version rebooted a healthy
// edge-dev2 on 2026-08-02.
func (d *daemon) noteJoinProgress(newState State) {
	rank := joinStageRank(newState)
	if rank == 0 || rank <= d.joinStageReached {
		return
	}
	d.joinStageReached = rank
	// WAIT_UPGRADE is entered on the same evidence as RUNNING, a
	// successful WaitReady, and can then take far longer than the
	// watchdog's stall limit.
	if newState == StateRunning || newState == StateWaitUpgrade {
		monitor.MarkJoinComplete()
		d.joinStageReached = 0
		return
	}
	monitor.NoteJoinProgress(newState.String())
}

// ===========================================================================
// State entry actions
// ===========================================================================

// enterState performs the entry action for the current state. Each
// entry action launches background work that eventually posts a
// completion event back to eventCh.
func (d *daemon) enterState(ctx context.Context) {
	switch d.state {

	case StateInit:
		d.startAsync(ctx, d.workInit, EvPrereqsDone)

	case StateInstalling:
		d.startAsync(ctx, d.workInstall, EvInstallDone)

	case StateStartingCtrd:
		d.startAsync(ctx, func(workCtx context.Context) error {
			state.WaitForItem(workCtx, "containerd")
			return prereqs.StartContainerd(workCtx)
		}, EvContainerdReady)

	case StateWaitingCommit:
		d.startAsync(ctx, d.workWaitCommit, EvCommitWaitDone)

	case StateConfiguring:
		d.startAsync(ctx, d.workConfigure, EvConfigureDone)

	case StateStartingK3s:
		d.enterStartingK3s(ctx)

	case StateImporting:
		d.startAsync(ctx, func(workCtx context.Context) error {
			if err := d.importHold(workCtx); err != nil {
				return err
			}
			return d.prepareImages(workCtx, zbootstatus.CurrentPartitionCommitted())
		}, EvImagesDone)

	case StateWaitK3sReady:
		d.startAsync(ctx, func(workCtx context.Context) error {
			if role.IsWitness() {
				return witness.WaitJoined(workCtx, readinessTimeout)
			}
			return k3s.WaitReady(workCtx, readinessTimeout)
		}, EvK3sReady)

	case StateDeploying:
		d.startAsync(ctx, d.workDeploy, EvDeployDone)

	case StateWaitUpgrade:
		d.startAsync(ctx, d.workUpgrade, EvUpgradeDone)

	case StateSnapshot:
		d.enterSnapshot(ctx)

	case StateRunning:
		d.enterRunning(ctx)

	case StateBackoff:
		d.enterBackoff()

	case StateStoppingK3s:
		d.enterStoppingK3s(ctx)

	case StateRunningHooks:
		d.runHooks(ctx)

	case StateClusterTransition:
		d.enterClusterTransition(ctx)

	case StateShuttingDown:
		d.doShutdown()

	case StateWitnessIdle:
		d.enterWitnessIdle(ctx)

	case StateQuorumRecovery:
		d.enterQuorumRecovery(ctx)

	case StatePreparingReboot:
		d.enterPreparingReboot(ctx)
	}
}

// workInit runs the prereqs pass, sets up the convert-to-single
// recovery flow, and computes the initial Phase. Output is stored
// in d.initRes for handleInit to publish into the daemon struct
// after EvPrereqsDone arrives.
func (d *daemon) workInit(workCtx context.Context) error {
	if role.IsWitness() {
		if err := prereqs.RunWitness(workCtx); err != nil {
			return err
		}
		// PhaseSteady: the witness has nothing to deploy or snapshot,
		// so no phase ever routes it differently.
		d.initRes = &initResult{phase: PhaseSteady}
		return nil
	}

	deviceName, uuid, eveRelease, err := prereqs.RunAll(workCtx)
	if err != nil {
		return err
	}

	// Devices that completed the K3sBase conversion under an older EVE
	// image carry the marker under its legacy name; without the rename
	// an already-converted device reads as un-converted and KubeVirt
	// gets reinstalled. RunAll is what mounts /var/lib, so this cannot
	// move any earlier — and must stay ahead of the read below.
	if err := state.MigrateLegacyBaseK3sMode(); err != nil {
		return fmt.Errorf("migrate legacy base-k3s-mode marker: %w", err)
	}

	res := initResult{
		deviceName:      deviceName,
		uuid:            uuid,
		eveRelease:      eveRelease,
		installKubevirt: true,
		installCDI:      true,
	}

	// KubeVirt is amd64-only upstream.
	if runtime.GOARCH != "amd64" {
		log.Printf("arch=%s — KubeVirt disabled", runtime.GOARCH)
		res.installKubevirt = false
	}

	nkm, err := state.IsMarked(state.NativeKubernetesMode)
	if err != nil {
		return fmt.Errorf("check native-kubernetes-mode marker: %w", err)
	}
	if nkm {
		log.Printf("native-kubernetes-mode (post K3sBase conversion) — KubeVirt and CDI disabled")
		res.installKubevirt = false
		res.installCDI = false
	}

	pendingConvert, err := state.IsConvertToSingleNode()
	if err != nil {
		return fmt.Errorf("check convert-to-single-node marker: %w", err)
	}
	if pendingConvert {
		log.Printf("convert-to-single-node flag found — resetting /var/lib for a first boot")
		// The node comes back the way a new device starts: first
		// boot installs this build's components. A failed reset must
		// abort, since k3s started on what is left would mix the
		// cluster's state into the single node.
		if err := state.ResetVarLib(); err != nil {
			return fmt.Errorf("convert-to-single: reset /var/lib: %w", err)
		}
		// Must abort as well: the record marks the server state the next
		// first boot creates as this node's own, so a later join as a
		// non-bootstrap node discards it instead of keeping its CA.
		if err := k3s.RecordSingleNodeIdentity(); err != nil {
			return fmt.Errorf("convert-to-single: record single-node identity: %w", err)
		}
		// Replicas written while this node was a cluster member belong
		// to no volume now. Non-fatal: leaving them wastes persist
		// space but does not stop the node from coming up single.
		if err := state.WipeOrphanedReplicas(); err != nil {
			log.Printf("WARNING: convert-to-single: wipe orphaned replicas: %v", err)
		}
		// Unmark failure must abort too: if the marker persists, the
		// next boot resets /var/lib again, this time over the
		// single node's own first-boot state.
		if err := state.Unmark(state.ConvertToSingleNode); err != nil {
			return fmt.Errorf("convert-to-single: unmark would reset /var/lib again on next boot: %w", err)
		}
	}

	initialized, err := state.IsInitialized()
	if err != nil {
		return fmt.Errorf("check initialized: %w", err)
	}
	if initialized {
		res.phase = PhaseSteady
		log.Printf("previously initialized — using restart phase")
	} else {
		res.phase = PhaseFirstBoot
		log.Printf("first boot — full initialization required")
	}

	d.initRes = &res
	return nil
}

// k3sUpdateAttempts and k3sUpdateRetryDelay bound how long INSTALLING
// retries a failed k3s update, about two minutes, before it goes on
// with the binary on disk. k3s is not running yet there, so a swap
// cannot race a restart.
var (
	k3sUpdateAttempts   = 5
	k3sUpdateRetryDelay = 10 * time.Second
)

// retryK3sUpdate runs check until it succeeds, the attempts run out or
// ctx ends, doubling the delay up to a minute.
func retryK3sUpdate(ctx context.Context, check func(context.Context) (bool, error)) (bool, error) {
	delay := k3sUpdateRetryDelay
	for attempt := 1; ; attempt++ {
		updated, err := check(ctx)
		if err == nil || attempt >= k3sUpdateAttempts {
			return updated, err
		}
		log.Printf("WARNING: k3s version check failed (attempt %d/%d): %v — retrying in %v",
			attempt, k3sUpdateAttempts, err, delay)
		select {
		case <-ctx.Done():
			return false, err
		case <-time.After(delay):
		}
		delay = min(2*delay, time.Minute)
	}
}

// workInstall checks the desired k3s version and runs
// EnsureInstalled. The image's own version is installed from the copy
// the kube container ships; only a k3s.version override is downloaded.
// A failed download is non-fatal: install proceeds with whatever binary
// is already on disk, so a network outage cannot keep a node that has
// k3s from starting it.
func (d *daemon) workInstall(workCtx context.Context) error {
	state.WaitForItem(workCtx, "k3s-install")
	if role.IsWitness() {
		// The witness reuses the binary the kube container installed
		// rather than fetching its own: it has no route off the cluster
		// network, and a second copy of k3s in its image would be paid
		// for in the rootfs of every eve-k device.
		if err := k3s.WaitSharedBinary(workCtx); err != nil {
			return err
		}
		return k3s.EnsureInstalled(workCtx)
	}
	updated, err := retryK3sUpdate(workCtx, func(ctx context.Context) (bool, error) {
		return update.CheckNodeComponents(ctx, d.supervisor)
	})
	if err != nil {
		log.Printf("WARNING: k3s version check failed: %v (continuing with whatever is on disk)",
			err)
	} else if updated {
		log.Printf("k3s binary updated — proceeding with install")
	}
	if err := k3s.EnsureInstalled(workCtx); err != nil {
		return err
	}
	// Hand the binary to the witness container. Non-fatal: the kube
	// role does not need it, and a device with no witness never reads
	// what this publishes.
	if err := k3s.PublishSharedBinary(); err != nil {
		log.Printf("WARNING: publish k3s for the witness: %v", err)
	}
	return nil
}

// errHoldForCommit is IMPORTING's way back to WAITING_COMMIT: it found
// the running partition uncommitted with overlayfs snapshots left.
var errHoldForCommit = errors.New("overlayfs snapshots are left and the update is not committed")

// holdContainerdCheck is how often a hold for the update commit checks
// that the user containerd is still there. A variable so tests can
// shorten it.
var holdContainerdCheck = 5 * time.Second

// holdForCommit is the one predicate for holding the bring-up until the
// update is committed: the running partition is not committed and an
// overlayfs snapshot is left in k8s.io or eve-user-apps. Only a release
// that unpacked its images into overlayfs leaves one, and until the
// commit EVE can fall back to that release, after a failed update test or
// any reboot; it must find what it left on /persist as it left it.
//
// Records without an overlayfs snapshot (an image whose conversion
// failed, an unpinned app image, records EVE-kvm left in eve-user-apps) do
// not hold: an earlier migration leaves them, and they would hold every
// later upgrade for the whole test window. A committed partition is not
// even read. An answer that cannot be read holds, with its error.
func (d *daemon) holdForCommit(ctx context.Context) (bool, error) {
	if zbootstatus.CurrentPartitionCommitted() {
		return false, nil
	}
	left, err := d.overlayfsLeft(ctx)
	if err != nil {
		return true, err
	}
	return left, nil
}

// workWaitCommit holds the bring-up while holdForCommit says so: nothing
// after this state runs before the commit. CONFIGURING copies CNI plugins
// onto /var/lib, IMPORTING re-points the payload's image names (and, once
// committed, migrates), and k3s writes its datastore and starts pods.
//
// An EROFS-to-EROFS upgrade, a fresh install and an ordinary reboot pass
// straight through. The hold ends on the ZbootStatus change that reports
// the commit. Meanwhile monitor.HoldForCommit keeps the join watchdog
// from rebooting, since a reboot now is a fallback. And if the user
// containerd exits, the hold ends with an error, so WAITING_COMMIT goes
// through STARTING_CTRD and back: pillar's baseosmgr waits for that
// containerd's socket before it handles the commit, so without one the
// commit never comes.
func (d *daemon) workWaitCommit(workCtx context.Context) error {
	// Before the first read, so that a commit landing after it still
	// wakes the wait.
	changed, cancel := zbootstatus.Subscribe()
	defer cancel()
	hold, err := d.holdForCommit(workCtx)
	if err != nil && !d.containerdRunning() {
		return fmt.Errorf("check for overlayfs snapshots: %w", err)
	}
	if !hold {
		return nil
	}
	// The read can take servingTimeout: the commit may have come, or the
	// state been left, meanwhile.
	if err := workCtx.Err(); err != nil {
		return err
	}
	if zbootstatus.CurrentPartitionCommitted() {
		return nil
	}

	part := "the running partition (no ZbootStatus yet)"
	if st, ok := zbootstatus.Current(); ok {
		part = fmt.Sprintf("partition %s (%s)", st.PartitionLabel, st.PartitionState)
	}
	if err != nil {
		log.Printf("WAITING_COMMIT: unknown whether overlayfs snapshots are left (%v); "+
			"holding until %s is committed", err, part)
	} else {
		log.Printf("WAITING_COMMIT: overlayfs snapshots of the previous release are left; "+
			"holding until %s is committed", part)
	}
	release := monitor.HoldForCommit()
	defer release()
	start := time.Now()
	tick := time.NewTicker(holdContainerdCheck)
	defer tick.Stop()
	for !zbootstatus.CurrentPartitionCommitted() {
		select {
		case <-workCtx.Done():
			return workCtx.Err()
		case <-changed:
		case <-tick.C:
			if d.containerdExited() {
				return errors.New("the user containerd exited while holding for the update commit")
			}
		}
	}
	st, _ := zbootstatus.Current()
	log.Printf("WAITING_COMMIT: partition %s committed after %s; moving the images",
		st.PartitionLabel, time.Since(start).Round(time.Second))
	return nil
}

// importHold re-checks holdForCommit before IMPORTING changes anything,
// as defence in depth: an uncommitted partition with overlayfs snapshots
// left goes back to WAITING_COMMIT, by errHoldForCommit. An answer that
// cannot be read with the user containerd gone is returned as is, for
// IMPORTING's restart of it.
func (d *daemon) importHold(ctx context.Context) error {
	hold, err := d.holdForCommit(ctx)
	switch {
	case err != nil && !d.containerdRunning():
		return fmt.Errorf("check for overlayfs snapshots: %w", err)
	case err != nil:
		return fmt.Errorf("%w (unknown: %v)", errHoldForCommit, err)
	case hold:
		return errHoldForCommit
	}
	return nil
}

// workConfigure renders k3s drop-ins and pre-stages CNI plugins.
// A CNI staging failure is logged but does not block the FSM —
// the kubelet itself will retry the symlink lookups on every pod
// admission.
// enterWitnessIdle parks the witness with nothing running. Reached when
// the controller wants no witness here, which is the steady state on
// every device that is not the seed. k3s is stopped rather than left
// running: an idle witness that kept its etcd would still hold a vote
// in a cluster that no longer expects one.
// watchWitnessConfig turns EdgeNodeClusterStatus changes into
// EvConfigChange, but only those the witness acts on: a restart costs the
// cluster its third vote, so unrelated updates (port flaps, LB changes)
// must not trigger one.
func (d *daemon) watchWitnessConfig(ctx context.Context) {
	ch, cancel := encstatus.Subscribe()
	defer cancel()
	last := witnessInputsOf(encstatus.Get())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			cur := witnessInputsOf(encstatus.Get())
			if cur == last {
				continue
			}
			last = cur
			select {
			case d.eventCh <- Event{Type: EvConfigChange}:
			case <-ctx.Done():
				return
			}
		}
	}
}

// witnessInputs is the part of EdgeNodeClusterStatus the witness reads.
type witnessInputs struct {
	present      bool
	witnessIP    string
	joinServerIP string
	token        string
	clusterID    uuid.UUID
	recoveryGen  uint32
	bootstrap    bool
}

func witnessInputsOf(st types.EdgeNodeClusterStatus, present bool) witnessInputs {
	if !present {
		return witnessInputs{}
	}
	return witnessInputs{
		present:      true,
		witnessIP:    st.WitnessIP.String(),
		joinServerIP: st.JoinServerIP.String(),
		token:        st.EncryptedClusterToken,
		clusterID:    st.ClusterID.UUID,
		recoveryGen:  st.QuorumRecoveryGeneration,
		bootstrap:    st.BootstrapNode,
	}
}

// pendingRecovery asks quorum what this node owes, and remembers it for
// the state that carries it out. Witness excluded: it converges through
// its own membership marker.
func (d *daemon) pendingRecovery() (quorum.Action, error) {
	if role.IsWitness() {
		return quorum.ActionNone, nil
	}
	in, needed, err := quorum.Evaluate()
	if err != nil || !needed {
		return quorum.ActionNone, err
	}
	d.recovery = in
	return in.Action, nil
}

// enterQuorumRecovery performs the action, then records it.
func (d *daemon) enterQuorumRecovery(ctx context.Context) {
	in := d.recovery
	log.Printf("QUORUM_RECOVERY — %s for generation %s", in.Action, in.Generation)
	d.startAsync(ctx, func(workCtx context.Context) error {
		cs, err := k3s.GetClusterStatus()
		if err != nil {
			return err
		}
		// Written before anything destructive, so a crash mid-action
		// resumes the same action rather than re-deciding against a
		// cluster status that may have moved on since.
		if err := quorum.WriteIntent(in); err != nil {
			return err
		}
		if in.Action == quorum.ActionPromote {
			if err := quorum.Promote(workCtx, d.supervisor, cs); err != nil {
				return err
			}
		}
		return quorum.CompleteIntent(in.Generation, in.Action == quorum.ActionPromote)
	}, EvRecoveryDone)
}

func (d *daemon) handleQuorumRecovery(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvRecoveryDone:
		d.lastError = nil
		if err := quorum.ClearFailure(); err != nil {
			log.Printf("WARNING: clear recovery failure record: %v", err)
		}
		// The witness may join the recovered cluster again. Released
		// here rather than inside the action so a failed promote keeps
		// it held across the retry.
		if err := quorum.ReleaseWitnessFence(); err != nil {
			log.Printf("WARNING: release witness fence: %v", err)
		}
		if d.deferredClusterToSingle {
			// The controller withdrew this node's cluster config while
			// the recovery ran. Nothing further is worth converging to.
			d.deferredClusterToSingle = false
			d.restartReason = restartClusterToSingle
			d.backoff = minBackoff
			d.transition(ctx, StateClusterTransition, "recovery-done/cluster-to-single")
			return
		}
		// Back through CONFIGURING: the drop-ins still describe the
		// cluster as it was, and re-rendering them against current
		// status is what makes a promoted node the seed.
		d.phase = PhaseSteady
		d.transition(ctx, StateConfiguring, "recovery-done")

	case EvError:
		d.lastError = ev.Err
		if err := quorum.WriteFailure(d.recovery.Generation, ev.Err); err != nil {
			log.Printf("WARNING: record recovery failure: %v", err)
		}
		if d.deferredClusterToSingle {
			// No attempt is running, so the withdrawal need not wait
			// for one that succeeds: drop the intent, or it would be
			// resumed, and let the witness back in.
			if err := quorum.ClearIntent(); err != nil {
				log.Printf("WARNING: clear recovery intent: %v", err)
			}
			if err := quorum.ReleaseWitnessFence(); err != nil {
				log.Printf("WARNING: release witness fence: %v", err)
			}
			d.deferredClusterToSingle = false
			d.restartReason = restartClusterToSingle
			d.backoff = minBackoff
			d.transition(ctx, StateClusterTransition, "recovery-failed/cluster-to-single")
			return
		}
		log.Printf("QUORUM_RECOVERY error: %v — retrying in %v", ev.Err, errorRetryDelay)
		d.retryCurrentState(ctx)

	case EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster:
		// Queued, never applied mid-action: the intent on disk names
		// what this node is part way through, and starting something
		// else now would leave it half converged.
		d.queueRestart(restartForEvent(ev.Type))
	}
}

func (d *daemon) enterWitnessIdle(ctx context.Context) {
	if d.supervisor != nil && d.supervisor.IsRunning() {
		// Belt and braces. Every ordinary route here stops k3s first, in
		// STOPPING_K3S, and leaves from there while the local etcd still
		// answers; by this point IsRunning is false. Kept for any future
		// route that parks the witness with k3s still up, where leaving
		// after the stop would be too late.
		witness.Leave(ctx)
		log.Printf("WITNESS_IDLE — stopping k3s")
		if err := d.supervisor.Stop(); err != nil {
			log.Printf("WARNING: stop k3s for idle: %v", err)
		}
	}
	d.cancelExitWatcher()
	witnessstatus.SetState(types.WitnessEtcdStateIdle, "")
	log.Printf("WITNESS_IDLE — no witness wanted on this device")
}

// handleWitnessIdle waits for the controller to change its mind. The
// cluster-status watcher is what wakes it.
func (d *daemon) handleWitnessIdle(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvConfigChange, EvSocketRestart, EvSIGHUP:
		d.transition(ctx, StateConfiguring, "witness-config-change")
	}
}

// witnessPrunePass asks the kube role on this device to clear stale
// witness members before a cold join, and reports whether that has
// happened yet.
//
// The removing has to be done by the node, not by the witness: a witness
// with a wiped data directory holds no client certificates and has no
// local etcd to ask, so it cannot reach a membership it is not yet in.
// A predecessor that was powered off before it could leave, or whose
// leave could not reach a quorum, is still registered under the witness
// peer URL — and that address follows the seed rather than the device,
// so this join would collide with it.
//
// Only on a cold join, and only once per join: a warm restart is already
// in the membership and would prune itself.
func (d *daemon) witnessPrunePass() error {
	if !witness.ColdJoin() {
		d.witnessPruneAsked = false
		return nil
	}
	if !d.witnessPruneAsked {
		if err := witness.RequestPrune(d.witnessIP); err != nil {
			return err
		}
		d.witnessPruneAsked = true
		return witness.ErrPrunePending
	}
	if pending, _ := witness.PruneRequested(); pending {
		return witness.ErrPrunePending
	}
	d.witnessPruneAsked = false
	return nil
}

// errNodeNotClustered reports that the colocated kube role has not yet
// become a cluster member. Transient like witness.ErrFenced rather than
// terminal like witness.ErrNotWanted: CONFIGURING retries.
var errNodeNotClustered = errors.New("node is not a cluster member yet")

func (d *daemon) workConfigure(workCtx context.Context) error {
	if role.IsWitness() {
		return d.workConfigureWitness(workCtx)
	}
	if err := k3s.Configure(workCtx); err != nil {
		return err
	}
	if err := prereqs.CopyCNIPlugins(); err != nil {
		log.Printf("WARNING: CNI plugin copy: %v", err)
	}
	return nil
}

func (d *daemon) workConfigureWitness(workCtx context.Context) error {
	// The witness renders its own drop-ins and needs no CNI
	// plugins: with no kubelet there is nothing to call them.
	cs, err := k3s.GetClusterStatus()
	if errors.Is(err, k3s.ErrClusterStatusUnavailable) {
		// No status means the device is in no cluster, so no witness is
		// wanted. The status arriving wakes it (see watchWitnessConfig).
		return witness.ErrNotWanted
	}
	if err != nil {
		return err
	}
	if !witness.Wanted(cs) {
		return witness.ErrNotWanted
	}
	if fenced, reason := witness.Fenced(); fenced {
		return fmt.Errorf("%w: %s", witness.ErrFenced, strings.TrimSpace(reason))
	}
	// The node this witness sits on has to be a cluster member first.
	// EdgeNodeClusterStatus names the witness as soon as the
	// controller does, but until the kube role has run the
	// single-to-cluster transition the token it rotates to is not yet
	// the one the witness was given, and k3s answers a join with
	// "not authorized" and exits. Retrying CONFIGURING costs seconds;
	// letting k3s fail costs the supervisor's backoff, which reaches
	// five minutes.
	if m := kubeinitstatus.Get().Membership; m != MembershipMember {
		return fmt.Errorf("%w: node membership is %q",
			errNodeNotClustered, m)
	}
	d.witnessIP = cs.WitnessIP
	// NIM plugs the veth on the same status this just read, so the
	// address can trail us by a reconciliation.
	if err := prereqs.WaitAddress(workCtx, cs.WitnessIP); err != nil {
		return err
	}
	// Wipe state belonging to a cluster this witness is no longer
	// part of before k3s can try to start against it.
	if err := witness.SyncMembership(cs); err != nil {
		return err
	}
	if err := d.witnessPrunePass(); err != nil {
		return err
	}
	return witness.Configure(cs)
}

// initKubeclient constructs the process-wide *kubeclient.Client on
// first call and starts its shared informer factories against
// d.rootCtx (so caches survive between work-goroutine cycles).
// Subsequent calls are no-ops. Safe to call from any state handler
// after k3s.WaitForK3sReady has fired — the kubeconfig file is
// guaranteed to exist by that point.
func (d *daemon) initKubeclient() error {
	if d.kc != nil {
		return nil
	}
	// Test-safety: transition-table tests exercise handleWaitK3sReady
	// without a real k3s process, so the kubeconfig file never
	// materialises. Detecting that here (rather than at kubeclient.New
	// time) lets the test-only path skip cleanly without a fake file.
	if _, err := os.Stat(state.K3sKubeconfig); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	kc, err := kubeclient.New(state.K3sKubeconfig)
	if err != nil {
		return err
	}
	kc.Start(d.rootCtx.Done())
	d.kc = kc
	kubeclient.SetDefault(kc)
	log.Printf("kubeclient: initialised from %s", state.K3sKubeconfig)
	return nil
}

// workDeploy deploys the cluster components. The /var/lib snapshot and
// the first-boot markers follow in StateSnapshot, which stops k3s first
// so the snapshot does not copy a datastore mid-write.
func (d *daemon) workDeploy(workCtx context.Context) error {
	return components.DeployAll(workCtx, d.rootCtx, d.signals,
		d.deviceName, d.installKubevirt, d.installCDI)
}

// publishInitialized publishes the post-bootstrap phase on the
// KubeInitStatus topic. Called immediately after the on-disk
// marker is written so subscribers (cluster-config monitor) wake
// without polling. Failure to publish is logged but not fatal:
// the file marker is still the durable record and the
// subscription seeding in main re-establishes the phase on the
// next daemon start.
func publishInitialized() {
	if err := kubeinitstatus.Publish(kubeinitstatus.KubeInitStatus{
		AllComponentsInitialized: true,
	}); err != nil {
		log.Printf("WARNING: publish KubeInitStatus: %v", err)
	}
}

// enterClusterTransition launches the async transition worker.
// The worker drives Supervisor.Stop and RunHooks itself, so the
// FSM stays in StateClusterTransition for the entire sequence.
// The k3s exit watcher is cancelled first because the worker will
// intentionally stop k3s — without this we'd see a spurious
// EvK3sExited racing EvTransitionDone.
func (d *daemon) enterClusterTransition(ctx context.Context) {
	d.cancelExitWatcher()

	reason := d.restartReason
	log.Printf("CLUSTER_TRANSITION: reason=%s", restartReasonString(reason))

	d.setTransitionStep("starting")
	progress := func(step string) { d.setTransitionStep(step) }

	previousWork := d.runningWork()
	d.startAsync(ctx, func(workCtx context.Context) error {
		switch reason {
		case restartSingleToCluster:
			return clustermode.NewRunner(d.supervisor, progress).Run(workCtx)
		case restartClusterToSingle:
			if len(previousWork) > 0 {
				log.Printf("CLUSTER_TRANSITION: waiting up to %v for the cancelled work to stop",
					previousWorkTimeout)
			}
			if err := waitForWork(workCtx, previousWork, previousWorkTimeout); err != nil {
				if ctxErr := workCtx.Err(); ctxErr != nil {
					return ctxErr
				}
				log.Printf("CLUSTER_TRANSITION: %v; cleaning up anyway", err)
			}
			d.setTransitionStep("cluster-to-single-reboot")
			return clustermode.RunClusterToSingle()
		default:
			return fmt.Errorf("unexpected restart reason in CLUSTER_TRANSITION: %s",
				restartReasonString(reason))
		}
	}, EvTransitionDone)
}

// enterStartingK3s creates or reuses the supervisor, starts k3s,
// and watches for the kubeconfig file. A stale running supervisor
// from a previous cycle is stopped first — a leaked instance
// would hold the API ports and the new Start would error with
// EADDRINUSE.
//
// On a cold boot in cluster mode this also applies the rank-
// based startup stagger (clustermode.ConsumeStartupRank) so
// simultaneous power-up of all control-plane nodes doesn't race
// etcd joins. The rank file is consumed on read so the delay
// only fires on the boot immediately after it was written.
func (d *daemon) enterStartingK3s(ctx context.Context) {
	if delay, ok := clustermode.ConsumeStartupRank(); ok {
		log.Printf("STARTING_K3S: applying staggered delay %s", delay)
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}

	// Restore the persisted k3s node password before any code path
	// can launch k3s. /etc/rancher/node/password lives on the kube
	// container's tmpfs overlay and would otherwise be regenerated
	// to a new random value on each reboot, causing the server to
	// log NodePasswordValidationFailed against the original hash
	// stored in <hostname>.node-password.k3s.
	if err := k3s.RestoreNodePassword(); err != nil {
		log.Printf("WARNING: restore node password: %v", err)
	}

	if d.supervisor != nil && d.supervisor.IsRunning() {
		log.Printf("stopping stale k3s instance before restart")
		if err := d.supervisor.Stop(); err != nil {
			// ErrPortsStillBound means a follow-up Start will
			// hit EADDRINUSE. Surfacing as EvError routes us to
			// retryCurrentState, which after a few rounds with
			// the orphan sweep usually resolves the bind.
			// Failing loud is critical: silently looping on
			// "stop stale supervisor" with no signal to the
			// status socket is the worst failure mode.
			if errors.Is(err, k3s.ErrPortsStillBound) {
				log.Printf("WARNING: k3s ports still bound after Stop: %v — surfacing as error",
					err)
				if ctx.Err() == nil {
					d.eventCh <- Event{Type: EvError, Err: err}
				}
				return
			}
			log.Printf("WARNING: stop stale supervisor: %v (continuing to Start)", err)
		}
	}

	// A k3s binary swapped since the last start (controller-set k3s
	// version, or a base OS update) has cleared the install marker. It
	// must be unpacked and have multus linked into its new data dir
	// before the server starts; the RUNNING-state swap reaches here
	// through BACKOFF, not INSTALLING. The unpack is slow, so it runs as
	// work and STARTING_K3S is entered again once it is done.
	if marked, err := state.IsMarked(state.K3sInstalledUnpacked); err != nil || !marked {
		log.Printf("STARTING_K3S: k3s binary not unpacked yet, unpacking it first")
		d.startAsync(ctx, k3s.EnsureInstalled, EvInstallDone)
		return
	}

	// Refresh the staged NVIDIA manifest before k3s applies it.
	if err := components.StageNvidiaManifest(); err != nil {
		log.Printf("WARNING: stage NVIDIA manifest: %v", err)
	}

	if err := d.supervisor.Start(); err != nil {
		log.Printf("failed to start k3s: %v", err)
		if ctx.Err() == nil {
			d.eventCh <- Event{Type: EvError, Err: fmt.Errorf("start k3s: %w", err)}
		}
		return
	}

	pid := d.supervisor.K3sPID()
	log.Printf("k3s started (pid=%d, phase=%s)", pid, d.phase)

	setIOPriority(pid)

	exitCtx, exitCancel := context.WithCancel(ctx)
	d.cancelExit = exitCancel
	go d.watchK3sExit(exitCtx)

	d.startAsync(ctx, func(workCtx context.Context) error {
		if role.IsWitness() {
			// No kubeconfig to wait for: it points at a local
			// apiserver, which the witness disables. The real gate
			// is the etcd join, checked in WAIT_K3S_READY.
			return nil
		}
		tCtx, tCancel := context.WithTimeout(workCtx, kubeconfigTimeout)
		defer tCancel()
		return k3s.WaitKubeconfig(tCtx)
	}, EvK3sStarted)
}

// enterRunning brings up the steady-state supporting goroutines:
// CNI DHCP daemon, monitor, monitor→event bridge, health ticker.
func (d *daemon) enterRunning(ctx context.Context) {
	pid := 0
	if d.supervisor != nil {
		pid = d.supervisor.K3sPID()
	}
	log.Printf("RUNNING — k3s pid=%d, phase=%s, restarts=%d",
		pid, d.phase, d.restartCount)

	// Ensure the exit watcher is active. Kept ahead of the witness
	// branch below: a crashing k3s has to reach BACKOFF in both roles.
	if d.cancelExit == nil && d.supervisor != nil && d.supervisor.IsRunning() {
		exitCtx, exitCancel := context.WithCancel(ctx)
		d.cancelExit = exitCancel
		go d.watchK3sExit(exitCtx)
	}

	if role.IsWitness() {
		// Nothing below applies to the witness: it borrows no CPUs,
		// registers nothing, has no node password (no kubelet), runs no
		// DHCP daemon and has no kube API for the monitor to poll. Its
		// steady-state health is etcd membership, reported separately.
		d.runningCtx, d.cancelRunning = context.WithCancel(ctx)
		go monitor.RunLogRotation(d.runningCtx)
		d.processPendingRestart()
		return
	}

	// Deploy is over; hand the borrowed CPUs back so steady state runs
	// inside the limits the device was configured with.
	if d.cpuLoan != nil {
		log.Printf("FIRST BOOT COMPLETE in %s (cpus=%d while borrowed)",
			time.Since(d.bootAt).Round(time.Second), prereqs.KubeCPUCount())
		d.cpuLoan.Restore()
		d.cpuLoan = nil
		log.Printf("steady-state cpus=%d", prereqs.KubeCPUCount())
	}

	d.runningCtx, d.cancelRunning = context.WithCancel(ctx)

	d.servicelbCleanup.Reset()

	d.startServices(d.runningCtx)

	// bridgeMonitorRestarts is started once in run() on the root context
	// — the cluster-config monitor feeds the same channel from outside
	// RUNNING, so a per-RUNNING bridge would drop those signals.

	d.healthTicker = time.NewTicker(healthCheckInterval)
	go d.forwardHealthTicks(d.runningCtx)

	d.maybeRemoveSuperseded()

	d.processPendingRestart()
}

// startRunningServices does what RUNNING needs outside the daemon: it
// logs the registration state, saves the node password, and starts the
// CNI DHCP daemon and the monitor, which runs until runningCtx ends.
func (d *daemon) startRunningServices(runningCtx context.Context) {
	// One-shot status line so operators can see the registration
	// state without scrolling through silent health-tick output.
	components.LogRegistrationStatus(runningCtx)

	// k3s is up and the supervisor is talking to it — persist the
	// node password it generated (or confirm the one we restored
	// still matches). Idempotent: equal contents = no-op. On a
	// brownfield first boot under this fix, this also arms the
	// stale-secret cleanup that runHealthWorker retries every tick.
	if err := k3s.SaveNodePassword(); err != nil {
		log.Printf("WARNING: save node password: %v", err)
	}

	// Start the CNI DHCP daemon eagerly. On PhaseSteady the DeployAll
	// graph is skipped, so without the eager start the daemon only
	// comes up on the first health tick — potentially 15+ seconds
	// after RUNNING — which delays pod admission for EVE apps using
	// multus dhcp-IPAM. StartDHCPDaemon is idempotent.
	if err := components.StartDHCPDaemon(); err != nil {
		log.Printf("warning: eager DHCP daemon start: %v", err)
	}

	d.mon = monitor.New(d.deviceName, d.uuid, d.eveRelease, d.installKubevirt)
	d.mon.StartWithRestartCh(runningCtx, d.monRestartCh)
}

func (d *daemon) enterBackoff() {
	log.Printf("BACKOFF — waiting %v before restart (restarts=%d)",
		d.backoff, d.restartCount)
	d.backoffTimer = time.AfterFunc(d.backoff, func() {
		d.eventCh <- Event{Type: EvBackoffExpired}
	})
}

func (d *daemon) enterStoppingK3s(ctx context.Context) {
	d.startAsync(ctx, func(workCtx context.Context) error {
		if role.IsWitness() {
			d.witnessLeaveIfUnwanted(workCtx)
		}
		if d.supervisor != nil {
			return d.supervisor.Stop()
		}
		return nil
	}, EvStopDone)
}

// witnessLeaveIfUnwanted removes this witness from the etcd membership
// when the config that triggered the stop no longer wants a witness here,
// which is what a seed moving to the other node looks like from in here.
//
// This is the last moment at which it can leave: Leave talks to the local
// etcd, which dies with k3s, and every route from RUNNING to WITNESS_IDLE
// goes through here first. Left behind, the member keeps the witness peer
// URL registered, and since the address follows the seed rather than the
// device, the witness starting on the new seed claims the same address and
// its join collides with this corpse.
func (d *daemon) witnessLeaveIfUnwanted(ctx context.Context) {
	if d.supervisor == nil || !d.supervisor.IsRunning() {
		return
	}
	cs, err := k3s.GetClusterStatus()
	if err != nil {
		log.Printf("WARNING: witness: cluster status before stop: %v", err)
		return
	}
	if witness.Wanted(cs) {
		return
	}
	log.Printf("witness: no longer wanted here — leaving the etcd membership " +
		"while the local etcd still answers")
	witness.Leave(ctx)
}

// ===========================================================================
// Reboot preparation and superseded system images
// ===========================================================================

// requestPrepareReboot answers a prepare-reboot request, which nodeagent
// sends before every planned reboot or power-off. The first moves the
// daemon to PREPARING_REBOOT, whatever it was doing; one that arrives
// while that work runs waits for its result, and one after it gets that
// result.
func (d *daemon) requestPrepareReboot(ctx context.Context, reply chan string) {
	if reply == nil {
		reply = make(chan string, 1) // a send on nil would block the loop
	}
	switch {
	case d.state == StateShuttingDown:
		reply <- "ERR: shutting down"
	case d.state == StatePreparingReboot && d.prepareResult != "":
		reply <- d.prepareResult
	case d.state == StatePreparingReboot:
		d.prepareWaiters = append(d.prepareWaiters, reply)
	default:
		d.prepareWaiters = append(d.prepareWaiters, reply)
		d.transition(ctx, StatePreparingReboot, "prepare-reboot")
	}
}

// enterPreparingReboot waits, off the loop, for the work the transition
// cancelled to return: a registration may still be writing links, a
// state's work may still start or stop k3s. EvWorkStopped reports the
// wait's end.
func (d *daemon) enterPreparingReboot(ctx context.Context) {
	d.prepareResult = ""
	work := d.runningWork()
	for _, w := range work {
		log.Printf("prepare-reboot: waiting for %s to return", w.what)
	}
	bound := d.workExitBound
	workCtx, finish := d.beginWork(ctx)
	go func() {
		defer finish()
		err := waitForWork(workCtx, work, bound)
		if workCtx.Err() != nil {
			return
		}
		select {
		case d.eventCh <- Event{Type: EvWorkStopped, Err: err}:
		case <-workCtx.Done():
		}
	}()
}

// startPrepareSteps decides, on the loop, what the preparation does, and
// runs it off it; EvPrepareDone carries the reply.
func (d *daemon) startPrepareSteps(ctx context.Context) {
	skip := ""
	switch vs := d.appliedVsBuild(); {
	case role.IsWitness():
		skip = "witness"
	case d.k3sBase():
		skip = "K3S_BASE cluster"
	case vs < 0:
		skip = "component pass pending"
	case vs > 0:
		skip = "components newer than this build"
	}
	removeFirst := skip == "" && !d.supersededRemoved
	workCtx, finish := d.beginWork(ctx)
	go func() {
		defer finish()
		reply := d.prepareForReboot(workCtx, skip, removeFirst)
		if workCtx.Err() != nil {
			return
		}
		select {
		case d.eventCh <- Event{Type: EvPrepareDone, Detail: reply}:
		case <-workCtx.Done():
		}
	}()
}

// prepareForReboot stops k3s and turns the payload's links into copies,
// so that the next boot, of whichever release, finds the images the
// cluster runs. It returns the reply. The superseded copies are deleted
// first, so /persist never holds two versions of an image, but for those
// a container still uses: the apps are halted by now, so that is rare.
// Unless the cluster runs this build's components, nothing is copied:
// while the pass is pending it may still run the superseded versions,
// after a forced fallback a newer release's.
func (d *daemon) prepareForReboot(ctx context.Context, skip string, removeFirst bool) string {
	var removeErr error
	if removeFirst {
		removeErr = d.runRemoveSuperseded(ctx)
	}
	// Even a failed Stop has killed k3s: only its port check fails.
	if err := d.stopK3s(); err != nil {
		log.Printf("WARNING: stop k3s before the reboot: %v", err)
	}
	switch {
	case skip != "":
		return "OK: copy skipped: " + skip
	case removeErr != nil:
		return "ERR: delete superseded images: " + removeErr.Error()
	case ctx.Err() != nil:
		return "ERR: " + ctx.Err().Error()
	}
	res, err := d.copyPayload()
	if err != nil {
		return "ERR: " + err.Error()
	}
	return fmt.Sprintf("OK: copied %d blobs, %d layers, %d bytes", res.Blobs, res.Layers, res.Bytes)
}

// handlePreparingReboot starts the preparation once the cancelled work
// has returned, and answers the waiting requests once it is done. Work
// still running after the bound leaves everything as it is. Nothing
// starts k3s again: the node reboots next.
func (d *daemon) handlePreparingReboot(ctx context.Context, ev Event) {
	switch ev.Type {
	case EvWorkStopped:
		if ev.Err != nil {
			d.finishPrepare(ctx, "ERR: "+ev.Err.Error())
			return
		}
		d.startPrepareSteps(ctx)
	case EvPrepareDone:
		d.finishPrepare(ctx, ev.Detail)
	}
}

// finishPrepare stores the reply and answers every waiting request.
func (d *daemon) finishPrepare(ctx context.Context, reply string) {
	log.Printf("prepare-reboot: %s", reply)
	d.prepareResult = reply
	for _, r := range d.prepareWaiters {
		r <- reply
	}
	d.prepareWaiters = nil
	if d.deferredClusterToSingle {
		d.deferredClusterToSingle = false
		d.restartReason = restartClusterToSingle
		d.backoff = minBackoff
		d.transition(ctx, StateClusterTransition, "prepare-done/cluster-to-single")
	}
}

// maybeRemoveSuperseded deletes the images this payload superseded, in
// the background, once the component pass has applied this build's
// components; until then the cluster may run them. Once per process,
// again at the next health tick after an error, and every
// passRetryInterval while containers use some.
func (d *daemon) maybeRemoveSuperseded() {
	if role.IsWitness() || d.supersededRemoved || d.removingSuperseded ||
		time.Now().Before(d.supersedeRetryAt) || d.appliedVsBuild() != 0 {
		return
	}
	d.removingSuperseded = true
	finish := d.trackWork("superseded image removal")
	go func(ctx context.Context) {
		defer finish()
		_ = d.runRemoveSuperseded(ctx)
	}(d.runningCtx)
}

// runRemoveSuperseded runs removeSuperseded and reports it with
// EvSupersedeDone. It returns its error; the images it kept are only
// logged.
func (d *daemon) runRemoveSuperseded(ctx context.Context) error {
	res, err := d.removeSuperseded(ctx)
	if res.Removed > 0 {
		log.Printf("deleted %d superseded system image record(s)", res.Removed)
	}
	if len(res.InUse) > 0 {
		log.Printf("kept %d superseded system image record(s) that containers use: %s",
			len(res.InUse), strings.Join(res.InUse, ", "))
	}
	if err != nil {
		log.Printf("WARNING: delete superseded system images: %v", err)
	}
	select {
	case d.eventCh <- Event{Type: EvSupersedeDone, Err: err, InUse: len(res.InUse) > 0}:
	case <-ctx.Done():
	}
	return err
}

// ===========================================================================
// Async work pattern
// ===========================================================================

// workItem is background work the loop started: what names it in a
// reply, and done is closed when it returns.
type workItem struct {
	what string
	done chan struct{}
}

// trackWork records background work about to start and returns the func
// its goroutine defers. Startup and cancellation stay with the caller;
// this only lets PREPARING_REBOOT wait for the work to return.
func (d *daemon) trackWork(what string) func() {
	d.unfinishedWork = d.runningWork()
	done := make(chan struct{})
	d.unfinishedWork = append(d.unfinishedWork, workItem{what: what, done: done})
	return func() { close(done) }
}

// runningWork returns the tracked work that has not returned yet.
func (d *daemon) runningWork() []workItem {
	return slices.DeleteFunc(slices.Clone(d.unfinishedWork), func(w workItem) bool {
		select {
		case <-w.done:
			return true
		default:
			return false
		}
	})
}

// beginWork starts the current state's async work: the context is
// cancelled by the next transition, and the func is deferred by the
// work's goroutine.
func (d *daemon) beginWork(ctx context.Context) (context.Context, func()) {
	workCtx, cancel := context.WithCancel(ctx)
	d.cancelWork = cancel
	return workCtx, d.trackWork(d.state.String())
}

// waitForWork waits for every item of work to return, at most bound, and
// names those still running then.
func waitForWork(ctx context.Context, work []workItem, bound time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	for _, w := range work {
		select {
		case <-w.done:
		case <-waitCtx.Done():
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var left []string
	for _, w := range work {
		select {
		case <-w.done:
		default:
			left = append(left, w.what)
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("work still running after %s: %s", bound, strings.Join(left, ", "))
	}
	return nil
}

// startAsync launches a goroutine to run fn. On success it sends
// doneEv; on error it sends EvError. If the work context is
// cancelled (because we transitioned to another state) the
// completion event is dropped so the new state's handler doesn't
// see stale results. A real error returned alongside a
// cancellation is logged before being dropped — without that,
// genuine failures vanish whenever the FSM happens to transition
// between the work returning and the channel send.
// runHooks runs the pre-restart hooks off the FSM goroutine and reports
// EvHooksFailed when one that must succeed did not, so the caller
// declines to start k3s against configuration the hook was supposed to
// install. Results are retained for the control socket.
func (d *daemon) runHooks(ctx context.Context) {
	workCtx, finish := d.beginWork(ctx)

	go func() {
		defer finish()
		var results []k3s.HookResult
		if d.supervisor != nil {
			results = d.supervisor.RunHooks()
		}
		if workCtx.Err() != nil {
			return
		}
		ev := Event{Type: EvHooksDone}
		if k3s.RequiredHookFailed(results) {
			ev = Event{Type: EvHooksFailed}
		}
		d.eventCh <- Event{Type: ev.Type, HookResults: results}
	}()
}

func (d *daemon) startAsync(ctx context.Context, fn func(context.Context) error, doneEv EventType) {
	workCtx, finish := d.beginWork(ctx)
	d.asyncSeq++
	seq := d.asyncSeq

	go func() {
		defer finish()
		err := fn(workCtx)
		if workCtx.Err() != nil {
			if err != nil &&
				!errors.Is(err, context.Canceled) &&
				!errors.Is(err, context.DeadlineExceeded) {
				log.Printf("WARNING: async work for %s returned err after cancellation (dropped): %v",
					doneEv, err)
			}
			return
		}
		if err != nil {
			d.eventCh <- Event{Type: EvError, Err: err, Seq: seq}
			return
		}
		d.eventCh <- Event{Type: doneEv, Seq: seq}
	}()
}

// previousWorkTimeout bounds how long a cleanup waits for the cancelled
// worker it replaces. The worker only notices cancellation between
// steps, so a step in flight can outlast it.
const previousWorkTimeout = 2 * time.Minute

// ===========================================================================
// k3s exit watcher
// ===========================================================================

// watchK3sExit waits for the supervisor to report exit and posts
// EvK3sExited. Cancelled via cancelExit when we intentionally stop
// k3s ourselves so the FSM doesn't double-handle the exit.
func (d *daemon) watchK3sExit(ctx context.Context) {
	if d.supervisor == nil {
		return
	}
	select {
	case <-d.supervisor.Done():
		d.eventCh <- Event{Type: EvK3sExited, Err: d.supervisor.LastExit()}
	case <-ctx.Done():
	}
}

func (d *daemon) cancelExitWatcher() {
	if d.cancelExit != nil {
		d.cancelExit()
		d.cancelExit = nil
	}
}

// ===========================================================================
// Control socket
// ===========================================================================

// listenSocket serves the Unix-domain control socket. Started
// once at daemon boot so external tools can query status / request
// restarts during long INSTALLING passes.
func (d *daemon) listenSocket(ctx context.Context) {
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("WARNING: remove stale socket %s: %v", socketPath, err)
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		// Without the control socket the daemon has no
		// out-of-band restart/status/stop channel. Fail loudly
		// rather than running headless.
		log.Fatalf("listen on %s: %v", socketPath, err)
	}
	defer func() { _ = listener.Close() }()

	// World-writable so any in-container process can talk to it.
	if err := os.Chmod(socketPath, 0666); err != nil {
		log.Printf("WARNING: chmod %s: %v", socketPath, err)
	}

	log.Printf("control socket listening on %s", socketPath)

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("socket accept: %v", err)
			continue
		}
		go d.handleSocketConn(conn)
	}
}

func (d *daemon) handleSocketConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	// SetDeadline on a freshly-Accepted connection only fails if
	// the conn is already closed (race with shutdown). In that
	// case there is no work to do; bail out before trying to read
	// from a doomed conn.
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		log.Printf("control socket: SetDeadline: %v", err)
		return
	}

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}
	cmd := strings.TrimSpace(scanner.Text())

	switch cmd {
	case "restart":
		d.eventCh <- Event{Type: EvSocketRestart, Detail: "socket"}
		_, _ = conn.Write([]byte("OK: restart scheduled\n"))

	case "status":
		replyCh := make(chan string, 1)
		d.eventCh <- Event{Type: EvSocketStatus, Reply: replyCh}
		select {
		case resp := <-replyCh:
			_, _ = conn.Write([]byte(resp + "\n"))
		case <-time.After(3 * time.Second):
			_, _ = conn.Write([]byte("ERR: status timeout\n"))
		}

	case "stop":
		d.eventCh <- Event{Type: EvSocketStop, Detail: "socket"}
		_, _ = conn.Write([]byte("OK: stopping\n"))

	case "prepare-reboot":
		// The copy can take minutes.
		if err := conn.SetDeadline(time.Now().Add(prepareRebootTimeout)); err != nil {
			log.Printf("control socket: SetDeadline: %v", err)
			return
		}
		replyCh := make(chan string, 1)
		d.eventCh <- Event{Type: EvPrepareReboot, Reply: replyCh}
		select {
		case resp := <-replyCh:
			_, _ = conn.Write([]byte(resp + "\n"))
		case <-time.After(prepareRebootTimeout):
			_, _ = conn.Write([]byte("ERR: prepare-reboot timeout\n"))
		}

	case "graph":
		// Multi-line response terminated by conn close (deferred above).
		_, _ = conn.Write([]byte(d.graphReply()))

	default:
		_, _ = fmt.Fprintf(conn, "ERR: unknown command: %s\n", cmd)
	}
}

// graphReply answers `k3s-sctl graph`.
//
// The graph shape is static, but each signal edge is annotated with
// whether its condition currently holds, so a reader can tell a
// component that has not run yet from one that is blocked and on what.
//
// Refused for the witness rather than answered emptily. The graph is
// built without reference to the role, and the signal bus exists in
// both but is only ever published to by DeployAll, so a witness would
// print pkg/kube's components with every condition WAITING: not
// distinguishable from a node wedged before deploying anything, when in
// fact it deploys nothing.
func (d *daemon) graphReply() string {
	if role.IsWitness() {
		return "ERR: no deploy graph in the witness role: it installs no components\n"
	}
	edges, err := components.GraphEdges(d.installKubevirt, d.installCDI)
	if err != nil {
		return fmt.Sprintf("ERR: graph: %v\n", err)
	}
	return graphReport(edges, d.signals)
}

// logRetryOnce prints a retry reason only when it changes. The witness
// gates spend minutes returning the same one while they wait.
func (d *daemon) logRetryOnce(state string, err error) {
	msg := err.Error()
	if msg == d.lastRetryLogged {
		return
	}
	d.lastRetryLogged = msg
	log.Printf("%s error: %v — retrying in %v", state, err, errorRetryDelay)
}

func (d *daemon) statusString() string {
	parts := []string{fmt.Sprintf("state=%s", d.state)}

	switch {
	case d.supervisor != nil && d.supervisor.IsRunning():
		parts = append(parts, fmt.Sprintf("k3s=pid:%d", d.supervisor.K3sPID()))
		if !d.k3sStartedAt.IsZero() {
			parts = append(parts, fmt.Sprintf("uptime=%s",
				time.Since(d.k3sStartedAt).Truncate(time.Second)))
		}
	case d.state == StateStoppingK3s:
		parts = append(parts, "k3s=stopping")
	case d.state == StateBackoff:
		parts = append(parts, "k3s=dead")
	default:
		parts = append(parts, "k3s=not-started")
	}

	parts = append(parts,
		fmt.Sprintf("backoff=%s", d.backoff),
		fmt.Sprintf("restarts=%d", d.restartCount),
		fmt.Sprintf("phase=%s", d.phase))

	// A staged breakpoint file is visible to anyone with a shell; what
	// only the daemon knows is whether it has actually reached that
	// point and stopped there. Report it prominently — a held daemon
	// otherwise looks identical to a stuck one.
	if item, since, ok := state.HeldBreakpoint(); ok {
		parts = append(parts, fmt.Sprintf("breakpoint=%s held=%s",
			item, time.Since(since).Truncate(time.Second)))
	}
	if d.lastError != nil {
		parts = append(parts, fmt.Sprintf("last-error=%q", d.lastError.Error()))
	}
	if d.pendingRestart != nil {
		parts = append(parts,
			fmt.Sprintf("pending-restart=%s", restartReasonString(*d.pendingRestart)))
	}
	if d.state == StateClusterTransition {
		if step := d.getTransitionStep(); step != "" {
			parts = append(parts, fmt.Sprintf("transition-step=%s", step))
		}
	}
	if s := hookResultsString(d.hookResults); s != "" {
		parts = append(parts, s)
	}
	if s := signalsString(d.signals); s != "" {
		parts = append(parts, s)
	}
	return "OK: " + strings.Join(parts, " ")
}

// graphReport renders the deploy graph with each signal edge annotated
// by whether its condition holds, plus the set of components still
// blocked and what they are blocked on. bus may be nil, in which case
// every condition reads as unmet.
func graphReport(edges []deploy.Edge, bus *deploy.Bus) string {
	if len(edges) == 0 {
		return "OK: graph has no dependency edges\n"
	}
	var met map[deploy.Signal]bool
	if bus != nil {
		met = bus.Snapshot()
	}

	// Align the arrow column so a dozen edges stay scannable.
	fromW, toW := 0, 0
	for _, e := range edges {
		fromW = max(fromW, len(e.From))
		toW = max(toW, len(e.To))
	}

	var b strings.Builder
	b.WriteString("OK: deploy graph\n")
	blockedOn := make(map[string][]string)
	for _, e := range edges {
		fmt.Fprintf(&b, "  %-*s → %-*s  ", fromW, e.From, toW, e.To)
		if e.Rule != "signal" {
			fmt.Fprintf(&b, "%s\n", e.Rule)
			continue
		}
		state := "WAITING"
		if met[e.Signal] {
			state = "met"
		} else {
			blockedOn[e.To] = append(blockedOn[e.To], string(e.Signal))
		}
		fmt.Fprintf(&b, "signal %s [%s]\n", e.Signal, state)
	}

	// Signals the graph declares, so an unmet condition nobody is
	// waiting on yet is still visible.
	declared := make(map[deploy.Signal]bool)
	for _, e := range edges {
		if e.Rule == "signal" {
			declared[e.Signal] = true
		}
	}
	for s := range met {
		declared[s] = true
	}
	names := make([]string, 0, len(declared))
	for s := range declared {
		names = append(names, string(s))
	}
	sort.Strings(names)
	b.WriteString("signals:")
	for _, n := range names {
		state := "waiting"
		if met[deploy.Signal(n)] {
			state = "met"
		}
		fmt.Fprintf(&b, " %s=%s", n, state)
	}
	b.WriteString("\n")

	if len(blockedOn) == 0 {
		b.WriteString("blocked: none\n")
		return b.String()
	}
	gated := make([]string, 0, len(blockedOn))
	for name := range blockedOn {
		gated = append(gated, name)
	}
	sort.Strings(gated)
	b.WriteString("blocked:")
	for _, name := range gated {
		sort.Strings(blockedOn[name])
		fmt.Fprintf(&b, " %s(%s)", name, strings.Join(blockedOn[name], ","))
	}
	b.WriteString("\n")
	return b.String()
}

// hookResultsString renders the last pre-restart hook run as
// hooks=name:ok,other:exit3, prefixing a required hook with '!' so an
// operator can tell which failure blocked the restart.
func hookResultsString(rs []k3s.HookResult) string {
	if len(rs) == 0 {
		return ""
	}
	items := make([]string, 0, len(rs))
	for _, r := range rs {
		name := r.Name
		if r.Required {
			name = "!" + name
		}
		if r.Err == nil {
			items = append(items, name+":ok")
			continue
		}
		items = append(items, fmt.Sprintf("%s:exit%d", name, r.ExitCode))
	}
	return "hooks=" + strings.Join(items, ",")
}

// signalsString renders the latched readiness signals, sorted so the
// status line is stable across calls.
func signalsString(bus *deploy.Bus) string {
	if bus == nil {
		return ""
	}
	snap := bus.Snapshot()
	if len(snap) == 0 {
		return ""
	}
	names := make([]string, 0, len(snap))
	for s, set := range snap {
		if set {
			names = append(names, string(s))
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return "signals=" + strings.Join(names, ",")
}

// ===========================================================================
// Restart queuing
// ===========================================================================

// queueRestart stores a restart request for later processing.
// Higher-priority reasons override lower-priority ones — the
// numeric ordering of restartReason is the priority ordering, so
// a cluster recycle outranks a SIGHUP outranks a crash.
func (d *daemon) queueRestart(reason restartReason) {
	if d.pendingRestart == nil || reason > *d.pendingRestart {
		d.pendingRestart = &reason
		log.Printf("queued restart: %s (state=%s)",
			restartReasonString(reason), d.state)
	} else {
		log.Printf("restart already queued with higher priority (%s >= %s)",
			restartReasonString(*d.pendingRestart), restartReasonString(reason))
	}
}

// processPendingRestart re-posts a queued restart back into the
// event channel so handleRunning processes it through the normal
// path. Called on RUNNING entry from the run-loop goroutine; the
// channel send is done from a fresh goroutine so a transiently-
// full eventCh cannot deadlock the only reader.
func (d *daemon) processPendingRestart() {
	if d.pendingRestart == nil {
		return
	}
	reason := *d.pendingRestart
	d.pendingRestart = nil
	log.Printf("processing queued restart: %s", restartReasonString(reason))

	var ev Event
	switch reason {
	case restartSocket:
		ev = Event{Type: EvSocketRestart, Detail: "queued"}
	case restartSIGHUP:
		ev = Event{Type: EvSIGHUP, Detail: "queued"}
	case restartConfigChange:
		ev = Event{Type: EvConfigChange, Detail: "queued"}
	case restartFullRecycle:
		ev = Event{Type: EvClusterRecycle, Detail: "queued"}
	case restartSingleToCluster:
		ev = Event{Type: EvSingleToCluster, Detail: "queued"}
	case restartClusterToSingle:
		ev = Event{Type: EvClusterToSingle, Detail: "queued"}
	default:
		// A reason value outside the declared set indicates a bug
		// in the queue path (e.g. someone widened the enum without
		// updating this switch). Re-queue so the next entry into
		// RUNNING tries again and the BUG line stays visible.
		log.Printf("BUG: unknown queued restart reason %d — re-queueing",
			int(reason))
		d.pendingRestart = &reason
		return
	}

	// Send from a goroutine to avoid blocking the run loop on a
	// momentarily-full eventCh buffer.
	go func(e Event) { d.eventCh <- e }(ev)
}

// restartForEvent maps an inbound event to a restart reason for
// queueing. Unknown event types are not silently downgraded — they
// surface a BUG log line and fall through to restartSocket so the
// daemon still makes forward progress on a misrouted event.
func restartForEvent(evType EventType) restartReason {
	switch evType {
	case EvSocketRestart:
		return restartSocket
	case EvSIGHUP:
		return restartSIGHUP
	case EvConfigChange:
		return restartConfigChange
	case EvClusterRecycle:
		return restartFullRecycle
	case EvSingleToCluster:
		return restartSingleToCluster
	case EvQuorumRecovery:
		return restartQuorumRecovery
	case EvClusterToSingle:
		return restartClusterToSingle
	}
	log.Printf("BUG: restartForEvent called with non-restart event %s — defaulting to socket-restart",
		evType)
	return restartSocket
}

// ===========================================================================
// Monitor → event bridge
// ===========================================================================

// bridgeMonitorRestarts converts monitor restart reasons into FSM
// events. The mapping is explicit per reason; an unknown reason
// falls through to EvConfigChange (the cheapest restart that
// still re-reads config) with a BUG log so a future monitor
// constant added without updating this switch is visible.
func (d *daemon) bridgeMonitorRestarts(ctx context.Context) {
	for {
		select {
		case reason := <-d.monRestartCh:
			d.bridgeOneMonitorRestart(reason)
		case <-ctx.Done():
			return
		}
	}
}

// bridgeOneMonitorRestart is the per-reason mapping, pulled out
// so it can be unit-tested without the channel/goroutine plumbing.
func (d *daemon) bridgeOneMonitorRestart(reason monitor.RestartReason) {
	var ev Event
	switch reason {
	case monitor.RestartFullRecycle:
		ev = Event{Type: EvClusterRecycle, Detail: "monitor"}
	case monitor.RestartConfigChange:
		ev = Event{Type: EvConfigChange, Detail: "monitor"}
	case monitor.RestartSingleToCluster:
		ev = Event{Type: EvSingleToCluster, Detail: "monitor"}
	case monitor.RestartQuorumRecovery:
		ev = Event{Type: EvQuorumRecovery, Detail: "monitor"}
	case monitor.RestartClusterToSingle:
		ev = Event{Type: EvClusterToSingle, Detail: "monitor"}
	default:
		log.Printf("BUG: unknown monitor.RestartReason %d — defaulting to EvConfigChange",
			reason)
		ev = Event{
			Type:   EvConfigChange,
			Detail: fmt.Sprintf("monitor-reason-%d-unknown", reason),
		}
	}
	d.eventCh <- ev
}

// runHealthWorker runs the periodic health checks and the
// per-cluster-type steady-state actions in a worker goroutine. It
// always posts EvHealthDone back to the event loop (even on early
// return) so handleRunning can clear healthInflight.
//
// mon and sup are passed in (rather than read from d) so the
// worker holds stable references — the run loop nils d.mon when
// leaving RUNNING, and an unsynchronised read here would race or
// nil-deref. tryPass asks it whether a pending component pass can
// start.
func (d *daemon) runHealthWorker(ctx context.Context, mon *monitor.Monitor, sup *k3s.Supervisor, tryPass bool) {
	defer func() {
		select {
		case d.eventCh <- Event{Type: EvHealthDone}:
		case <-ctx.Done():
		}
	}()

	// Steady-state breakpoint: holding this stops the per-tick
	// housekeeping — k3s restarts, manifest re-apply, drift checks —
	// so a node can be worked on by hand without the daemon undoing
	// it. The shell's wait_for_item "wait", once per main loop.
	state.WaitForItem(ctx, "wait")

	if mon != nil {
		mon.RunHealthChecks(ctx)
	}
	if ctx.Err() != nil {
		return
	}

	// A k3s swap deferred for the EVE image commit goes through
	// WAIT_UPGRADE, which stops k3s as planned.
	if tryPass && k3sSwapDue() {
		select {
		case d.eventCh <- Event{Type: EvUpdateRetry}:
		case <-ctx.Done():
		}
		return
	}

	ct, err := k3s.GetClusterType()
	if err != nil {
		log.Printf("WARNING: get cluster type: %v", err)
		return
	}

	// K3sBase clusters defer registration until the replicated-
	// storage uninstall completes (signalled by NativeKubernetesMode);
	// every other cluster type stages the manifest as soon as it
	// appears. Idempotent; silent on the no-op path.
	if err := components.RegistrationApplyIfReady(ct == k3s.ClusterTypeBase); err != nil {
		log.Printf("WARNING: registration apply if ready: %v", err)
	}

	// SR-IOV manifest staging is per-tick + idempotent: hardware
	// detection via /sys/bus/pci, content-compare to avoid
	// rewriting the in-use sriov-cni binary, and the k3s auto-
	// deploy dir picks up the DaemonSet on next k3s reconcile.
	// Reconciles both ways, so a node an older EVE wrongly staged
	// the plugin to gets it retracted here. No-op on non-SR-IOV
	// hardware once the first tick has confirmed it.
	if err := components.ReconcileSRIOVManifests(ctx); err != nil {
		log.Printf("WARNING: reconcile SR-IOV manifests: %v", err)
	}

	// The NVIDIA device plugin is reconciled the same way: the manifest
	// for this image's NVIDIA platform staged, the node labelled while its
	// GPU is usable. Without an NVIDIA userland only a stale label is
	// dropped, once.
	if err := components.ReconcileNvidiaGPU(ctx); err != nil {
		log.Printf("WARNING: reconcile NVIDIA device plugin: %v", err)
	}

	// Restart the NVIDIA device-plugin pods when the EVE or user plugin
	// config ConfigMaps change; config-manager only reacts to node labels.
	if err := components.ReconcileNvidiaConfig(ctx); err != nil {
		log.Printf("WARNING: reconcile NVIDIA device-plugin config: %v", err)
	}

	// Remove servicelb and Traefik leftovers from before they were
	// disabled. Idle once a pass settles, until the next k3s start.
	d.servicelbCleanup.Run(ctx)

	// Deploy or remove kube-vip to match the controller's load balancer
	// configuration. Only the bootstrap node's status carries it.
	encStatus, encPresent := encstatus.Get()
	if err := components.ReconcileKubeVIP(ctx, encStatus, encPresent); err != nil {
		log.Printf("WARNING: reconcile kube-vip: %v", err)
	}

	// Keep the stale-mount-cleanup daemon alive. It shares the
	// kubelet mount namespace (inside the kube container) and
	// reaps stale Longhorn CSI block-volume staging mounts that
	// would otherwise pin a deleted device inode and break every
	// subsequent NodePublishVolume against that PV. Restart-on-
	// exit is the desired behaviour; the per-tick call provides
	// it without a watchdog.
	if err := components.StartStaleMountCleanup(); err != nil {
		log.Printf("WARNING: start stale-mount-cleanup: %v", err)
	}

	// Brownfield remediation: if SaveNodePassword detected a
	// first-boot fresh-password case, it left a flag for us. Delete
	// the now-stale cluster secret so k3s regenerates it against
	// the password we persisted. No-op on every other boot.
	if err := k3s.FixNodePasswordSecret(ctx); err != nil {
		log.Printf("WARNING: fix node password secret: %v", err)
	}

	// mgmtproxy cni0 anchor: ensure CDI importer pods can reach the
	// local mgmtproxy via HTTPS_PROXY=CNI0URL. Two parts run every
	// tick because both are recovery paths for upgrades and flannel
	// restarts:
	//   - SetupCNI0ProxyIP re-applies the link-local anchor on cni0
	//     if it's missing (no-op if already present, skipped on
	//     cold boot before flannel creates cni0).
	//   - PatchCDIProxyConfig re-asserts the CDI CR's importProxy
	//     spec so importer pods get the proxy env; safe to repeat
	//     because kubectl patch is idempotent.
	// Both are gated on CDI being requested for this device —
	// native-kubernetes-mode doesn't carry CDI. EnsureCDI installs it
	// on nodes initialized before CDI was deployed on their arch.
	if d.installCDI {
		if res, err := mgmtproxy.SetupCNI0ProxyIP(); err != nil {
			log.Printf("WARNING: setup cni0 proxy anchor: %v", err)
		} else if res == mgmtproxy.CNI0Assigned {
			log.Printf("mgmtproxy: assigned %s/32 to cni0", mgmtproxy.CNI0IP)
		}
		if installed, err := components.EnsureCDI(ctx); err != nil {
			log.Printf("WARNING: ensure CDI: %v", err)
		} else if installed {
			if err := mgmtproxy.PatchCDIProxyConfig(ctx); err != nil {
				log.Printf("WARNING: patch CDI proxy config: %v", err)
			}
		}
	}

	if _, err := k3s.ApplyUserOverrides(); err != nil {
		log.Printf("WARNING: apply user overrides: %v", err)
	}

	d.runSteadyStateStorage(ctx, ct, sup)

	// Persist this node's control-plane rank for the next boot's
	// staggered startup, and (if their flags are armed) sweep stale
	// masterleases and recycle the controller pods left blind by a
	// recent single->cluster conversion. All are no-ops in single-node
	// mode and after their work is done; they share one
	// GetClusterStatus read.
	if cs, err := k3s.GetClusterStatus(); err == nil {
		if rankErr := clustermode.SaveStartupRank(ctx, cs); rankErr != nil {
			log.Printf("WARNING: save startup rank: %v", rankErr)
		}
		if leaseErr := clustermode.CleanupStaleMasterleases(ctx, cs); leaseErr != nil {
			log.Printf("WARNING: masterleases cleanup: %v", leaseErr)
		}
		if ctrlErr := clustermode.RestartStaleControllers(ctx, cs,
			state.ToK8sName(d.deviceName)); ctrlErr != nil {
			log.Printf("WARNING: restart stale controllers: %v", ctrlErr)
		}
	}

	if ct == k3s.ClusterTypeReplicated {
		// Per-tick controller-driven k3s drift check. Base mode
		// receives drift signals via the registration manifest
		// server, not via update-component, so this only fires
		// for replicated clusters.
		if !update.K3sSwapDeferred() {
			if updated, err := update.CheckNodeComponents(ctx, sup); err != nil {
				log.Printf("WARNING: k3s version check: %v", err)
			} else if updated {
				log.Printf("k3s updated; supervisor will restart on next exit")
			}
		}

		if err := components.LonghornPostInstallConfig(); err != nil {
			log.Printf("WARNING: longhorn post-install config: %v", err)
		}

		if !role.IsWitness() {
			if err := update.KeepCommitMark(ctx); err != nil {
				log.Printf("WARNING: commit mark: %v", err)
			}
		}

		// A witness on this device is about to cold-join and cannot clear
		// stale members itself. Serviced from here because this tick only
		// runs while the node's own k3s is up, which is exactly when its
		// etcd can answer.
		if requested, addr := witness.PruneRequested(); requested {
			log.Printf("witness prune requested for %s", strings.TrimSpace(addr))
			witness.PruneMembers(ctx)
			if err := witness.ClearPruneRequest(); err != nil {
				log.Printf("WARNING: clear witness prune request: %v", err)
			}
		}

		// A pending pass runs in WAIT_UPGRADE, with pillar's gate
		// closed. One that was deferred, or that a node owes since it
		// became replicated, goes back there once it can start; until
		// then the gate stays open. With nothing pending, advance a
		// status an earlier step left unfinished.
		switch {
		case tryPass:
			if update.PassCanStart(ctx) {
				select {
				case d.eventCh <- Event{Type: EvUpdateRetry}:
				case <-ctx.Done():
				}
			}
		case !update.ComponentPassPending():
			update.ReleaseStaleUpdateStatus()
		}

		// On every tick: a component pass, which runs in WAIT_UPGRADE,
		// applies a new CDI manifest that drops the nodeSelector this
		// restores.
		if err := tiebreaker.WorkloadConfigReconcile(ctx); err != nil {
			log.Printf("WARNING: tie-breaker workload config: %v", err)
		}
	}
}

// runSteadyStateStorage applies the storage-class policy that
// matches the active ClusterType. The policy is:
//
//   - Unspecified + registration applied: controller owns storage
//     via the registration manifest, so we remove our defaults to
//     avoid double-provisioning.
//   - Unspecified + no registration: ensure our default storage
//     classes are present (single-node case).
//   - Replicated: same as the no-registration unspecified case.
//   - Base: cluster member; defaults belong to the bootstrap node
//     only, so the local copy must be cleaned up.
//
// Skipped entirely until longhorn is initialised AND ready —
// otherwise the storage-class apply races a not-yet-deployed
// longhorn driver. The sup parameter is the supervisor snapshot
// from runHealthWorker.
func (d *daemon) runSteadyStateStorage(ctx context.Context, ct k3s.ClusterType, sup *k3s.Supervisor) {
	if sup == nil || !sup.IsRunning() {
		return
	}

	lhMarked, err := state.IsMarked(state.LonghornInitialized)
	if err != nil {
		log.Printf("WARNING: check longhorn-initialized: %v", err)
		return
	}
	if !lhMarked {
		return
	}
	lhReady, err := components.LonghornIsReady(ctx)
	if err != nil {
		log.Printf("WARNING: check longhorn ready: %v", err)
		return
	}
	if !lhReady {
		return
	}

	switch ct {
	case k3s.ClusterTypeUnspecified:
		if components.RegistrationApplied(ctx) {
			if err := components.CleanupStorageClasses(ctx); err != nil {
				log.Printf("WARNING: cleanup storage classes: %v", err)
			}
			components.LonghornPostInstallConfigClean()
		} else if err := components.EnsureStorageClasses(); err != nil {
			log.Printf("WARNING: ensure storage classes: %v", err)
		}

	case k3s.ClusterTypeReplicated:
		if err := components.EnsureStorageClasses(); err != nil {
			log.Printf("WARNING: ensure storage classes: %v", err)
		}

	case k3s.ClusterTypeBase:
		if err := components.CleanupStorageClasses(ctx); err != nil {
			log.Printf("WARNING: cleanup storage classes: %v", err)
		}
		components.LonghornPostInstallConfigClean()
	}
}

// forwardHealthTicks forwards ticker ticks onto eventCh. Drops
// ticks when the event channel is full — the FSM has a slower
// drain rate than the ticker only when the loop itself is wedged,
// at which point a missed tick is the least of our problems.
func (d *daemon) forwardHealthTicks(ctx context.Context) {
	if d.healthTicker == nil {
		return
	}
	for {
		select {
		case <-d.healthTicker.C:
			select {
			case d.eventCh <- Event{Type: EvHealthTick}:
			default:
			}
		case <-ctx.Done():
			return
		}
	}
}

// ===========================================================================
// Backoff logic
// ===========================================================================

// computeBackoff updates d.backoff based on how long k3s lasted.
// A long-stable run (> stableThreshold) resets to the minimum;
// otherwise we double-up to maxBackoff. This gives the loop a
// fast recovery on transient crashes while throttling a tight
// crash loop.
func (d *daemon) computeBackoff() {
	if !d.k3sStartedAt.IsZero() && time.Since(d.k3sStartedAt) > stableThreshold {
		d.backoff = minBackoff
		log.Printf("k3s was stable (ran %s) — backoff reset to %v",
			time.Since(d.k3sStartedAt).Truncate(time.Second), d.backoff)
		return
	}
	d.backoff *= 2
	if d.backoff > maxBackoff {
		d.backoff = maxBackoff
	}
	log.Printf("k3s was unstable — backoff increased to %v", d.backoff)
}

func (d *daemon) stopBackoffTimer() {
	if d.backoffTimer != nil {
		d.backoffTimer.Stop()
		d.backoffTimer = nil
	}
}

// ===========================================================================
// Health and monitor cleanup
// ===========================================================================

func (d *daemon) stopHealthTicker() {
	if d.healthTicker != nil {
		d.healthTicker.Stop()
		d.healthTicker = nil
	}
}

func (d *daemon) stopMonitor() {
	if d.mon != nil {
		d.mon.Stop()
		d.mon = nil
	}
}

// ===========================================================================
// Error retry
// ===========================================================================

// retryCurrentState re-enters the current state after errorRetryDelay.
// The delay goroutine respects cancellation so it won't fire if we
// transition away in the meantime.
func (d *daemon) retryCurrentState(ctx context.Context) {
	workCtx, finish := d.beginWork(ctx)
	stateName := d.state.String() // snapshot for the goroutine
	go func() {
		defer finish()
		select {
		case <-time.After(errorRetryDelay):
			select {
			case d.eventCh <- Event{Type: EvRetry, Detail: stateName}:
			case <-workCtx.Done():
			}
		case <-workCtx.Done():
		}
	}()
}

// ===========================================================================
// Shutdown
// ===========================================================================

// doShutdown stops k3s, the monitor, timers, and async work in
// order, then returns control to the run loop, which exits on
// seeing StateShuttingDown.
func (d *daemon) doShutdown() {
	log.Printf("shutting down")

	if d.cancelWork != nil {
		d.cancelWork()
		d.cancelWork = nil
	}
	d.cancelExitWatcher()
	d.stopMonitor()
	d.stopHealthTicker()
	d.stopBackoffTimer()

	if d.supervisor != nil && d.supervisor.IsRunning() {
		log.Printf("stopping k3s for shutdown")
		if err := d.supervisor.Stop(); err != nil {
			log.Printf("WARNING: stop k3s during shutdown: %v", err)
		}
	}

	for _, r := range d.prepareWaiters {
		r <- "ERR: shutting down"
	}
	d.prepareWaiters = nil

	log.Printf("shutdown complete")
}

// ===========================================================================
// I/O priority helper
// ===========================================================================

// setIOPriority sets best-effort I/O class with the highest
// priority for the given PID. Failures are logged but non-fatal —
// k3s runs fine without a tweaked ionice; the goal is to keep
// kube control-plane chatter ahead of bulk pod I/O on busy
// devices.
func setIOPriority(pid int) {
	if pid <= 0 {
		return
	}
	cmd := exec.Command("ionice", "-c2", "-n0", "-p", fmt.Sprintf("%d", pid))
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("WARNING: ionice pid=%d: %v (%s)", pid, err,
			strings.TrimSpace(string(out)))
		return
	}
	log.Printf("ionice: best-effort/0 set for k3s pid=%d", pid)
}
