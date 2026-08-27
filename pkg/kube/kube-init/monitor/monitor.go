// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package monitor implements ongoing tasks that run while
// kube-init is in the RUNNING state: cluster-config watch, user-
// override watch, periodic health checks, log rotation, kubeconfig
// sync, and the VNC proxy lifecycle.
//
// All goroutines are cancellable via context and Monitor.Stop().
package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/components"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/images"
	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeinitstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/prereqs"
	"github.com/lf-edge/eve/pkg/kube/kube-init/quorum"
	"github.com/lf-edge/eve/pkg/kube/kube-init/role"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	"github.com/lf-edge/eve/pkg/kube/kube-init/tiebreaker"
	"github.com/lf-edge/eve/pkg/kube/kube-init/vnc"
	"github.com/lf-edge/eve/pkg/kube/kube-init/zbootstatus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Per-loop intervals. Vars so tests can shrink them.
var (
	healthCheckInterval  = 15 * time.Second
	overridePollInterval = 15 * time.Second
	// clusterConfigRetryDelay backs off StartClusterConfigMonitor after
	// the loop returns an error (a bad cluster-mode marker read). Short:
	// while it is down, cluster-config edges are missed.
	clusterConfigRetryDelay = 5 * time.Second

	// clusterJoinRetryInterval is the tick of StartJoinWatchdog, which
	// runs only while a single→cluster join is in flight. The
	// cluster-config monitor itself is fully event-driven on
	// EdgeNodeClusterStatus pubsub edges.
	clusterJoinRetryInterval = 15 * time.Second
)

// maxLogSize is the rotation threshold for k3s.log and friends.
// 5 MB is empirical: large enough to capture meaningful context
// across a restart, small enough that rotation is cheap on a
// modest persist partition.
const maxLogSize = 5 * 1024 * 1024

// RestartReason describes why the monitor wants the FSM to bounce
// k3s. Type-aliased to int so the FSM's `chan int` accepts these
// values without conversion. Values are aligned with the
// restartReason constants in the daemon entry point.
type RestartReason = int

const (
	// RestartConfigChange — a user override or cluster config changed.
	RestartConfigChange RestartReason = 3
	// RestartFullRecycle — return the FSM to its CONFIGURE_K3S state.
	RestartFullRecycle RestartReason = 4
	// RestartSingleToCluster — run the single → cluster transition.
	RestartSingleToCluster RestartReason = 5
	// RestartClusterToSingle — run the cluster → single transition.
	RestartClusterToSingle RestartReason = 6
	// RestartQuorumRecovery — converge to the controller's
	// quorum-recovery generation.
	RestartQuorumRecovery RestartReason = 7
)

// Monitor owns the running-state goroutines.
type Monitor struct {
	deviceName      string
	uuid            string
	eveRelease      string
	installKubevirt bool

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	// containerd is the cached client used by reimportImages. Lazily
	// dialled on first use so we don't spend the boot budget on it,
	// and Closed by Stop so tests + shutdown don't leak the socket.
	containerdMu sync.Mutex
	containerd   *kubectlx.ContainerdClient

	vncMgr *vnc.Manager
}

// nodeName is the name k3s registers this device's Node under. It is not
// the device name, which an operator chooses freely and which may have
// upper-case letters or underscores that a node name cannot have.
func (m *Monitor) nodeName() string {
	return state.ToK8sName(m.deviceName)
}

// New returns a Monitor configured for this device. The
// installKubevirt flag is set at deploy time and never flips
// without an FSM restart — passing it here avoids re-deriving it
// from state on every tick.
func New(deviceName, uuid, eveRelease string, installKubevirt bool) *Monitor {
	return &Monitor{
		deviceName:      deviceName,
		uuid:            uuid,
		eveRelease:      eveRelease,
		installKubevirt: installKubevirt,
		stopCh:          make(chan struct{}),
	}
}

// Start launches the background monitoring goroutines using an
// internal restart channel that logs (but does not propagate)
// restart signals. Use StartWithRestartCh when the caller wants
// restart signals routed to the FSM.
func (m *Monitor) Start(ctx context.Context) {
	internal := make(chan RestartReason, 1)
	m.startInternal(ctx, internal)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case reason := <-internal:
				log.Printf("k3s restart signalled by monitor (reason=%d, no external listener)",
					reason)
			}
		}
	}()
}

// StartWithRestartCh launches the monitoring goroutines AND
// forwards restart signals to externalCh. The send is
// non-blocking so a restart already in flight (channel full)
// suppresses the duplicate signal — the FSM picks up the pending
// one when it drains.
func (m *Monitor) StartWithRestartCh(ctx context.Context, externalCh chan<- RestartReason) {
	bridge := make(chan RestartReason, 1)
	m.startInternal(ctx, bridge)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case reason := <-bridge:
				log.Printf("k3s restart signalled by monitor (reason=%d), forwarding",
					reason)
				select {
				case externalCh <- reason:
				default:
					log.Printf("external restart channel full, restart already pending")
				}
			}
		}
	}()
}

// startInternal wires the core monitoring goroutines.
//
// The cluster-config monitor is deliberately NOT among them — it runs
// for the daemon's lifetime via StartClusterConfigMonitor. See that
// function for why.
func (m *Monitor) startInternal(ctx context.Context, restartCh chan<- RestartReason) {
	log.Printf("starting monitor goroutines (device=%s)", m.deviceName)
	m.spawn(ctx, func(c context.Context) { m.monitorUserOverridesLoop(c, restartCh) })
	m.spawn(ctx, m.logRotationLoop)
	m.spawn(ctx, m.kubeconfigSyncLoop)

	m.vncMgr = vnc.NewManager()
	m.spawn(ctx, func(c context.Context) { m.vncMgr.Run(c) })
}

// spawn runs fn under a context that cancels when EITHER the
// parent ctx is done OR the monitor is Stop()ed.
func (m *Monitor) spawn(parent context.Context, fn func(context.Context)) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		merged, cancel := m.mergeCtx(parent)
		defer cancel()
		fn(merged)
	}()
}

// Stop closes the stop channel and waits for every spawned
// goroutine to return.
func (m *Monitor) Stop() {
	m.stopOnce.Do(func() {
		log.Printf("stopping monitor")
		close(m.stopCh)
	})
	m.wg.Wait()
	m.containerdMu.Lock()
	if m.containerd != nil {
		_ = m.containerd.Close()
		m.containerd = nil
	}
	m.containerdMu.Unlock()
	log.Printf("monitor stopped")
}

// mergeCtx returns a context cancelled when either parent or
// m.stopCh fires. The bridging goroutine is tracked under m.wg so
// Stop()+Wait observes a clean drain.
func (m *Monitor) mergeCtx(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		select {
		case <-m.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// ---------------------------------------------------------------------------
// Periodic health checks
// ---------------------------------------------------------------------------

// RunHealthChecks runs the per-tick housekeeping.
//
// Ordering matters: fast restart-critical housekeeping FIRST so a
// slow image-import pass can't delay network-plane recovery. A
// post-restart first tick must not leave the DHCP daemon, multus,
// or CNI plugins missing for ~60s while it re-imports tarballs.
func (m *Monitor) RunHealthChecks(ctx context.Context) {
	// --- 1. Fast restart-critical housekeeping ---
	m.ensureDHCPRunning()
	m.copyCNIPluginsIfNeeded()

	multusMarked, err := state.IsMarked(state.MultusInitialized)
	if err != nil {
		log.Printf("warning: check multus marker: %v", err)
	} else if !multusMarked {
		rendered := true
		if _, err := os.Stat(components.MultusYAMLDst); errors.Is(err, os.ErrNotExist) {
			if err := m.assignMultusNodeIP(); err != nil {
				log.Printf("warning: render multus manifest: %v", err)
				rendered = false
			}
		}
		// Skip applyMultus when render failed: applying a stale
		// or missing manifest would just produce a more confusing
		// kubectl error on top of the render failure.
		if rendered {
			m.applyMultus(ctx)
		}
	}
	m.checkForMultusLinkRequest()

	// Unlike the labels below, this is not one-shot: it carries state
	// that changes over the node's life, so it is re-stamped whenever
	// it differs from what the node holds.
	m.StampNodeStatus(ctx)

	labelsMarked, err := state.IsMarked(state.NodeLabelsInitialized)
	if err != nil {
		log.Printf("warning: check node-labels marker: %v", err)
	} else if !labelsMarked {
		m.reapplyNodeLabels(ctx)
	}

	m.ensureDebugUser()

	// --- 2. Potentially slow work ---
	m.reimportImages(ctx)

	longhornMarked, err := state.IsMarked(state.LonghornInitialized)
	if err != nil {
		log.Printf("warning: check longhorn marker: %v", err)
	} else if longhornMarked {
		ready, err := components.LonghornIsReady(ctx)
		if err != nil {
			log.Printf("warning: longhorn readiness check: %v", err)
		} else if !ready {
			log.Printf("longhorn not ready this tick; skipping nsmounter overwrite")
		} else {
			components.CheckOverwriteNsmounter(ctx)
		}
	}

	if m.installKubevirt {
		migrated, err := state.IsMarked(state.KubevirtFeatureGatesMigrated)
		if err != nil {
			log.Printf("warning: check kubevirt feature-gate marker: %v", err)
		} else if !migrated {
			if err := components.MigrateKubeVirtFeatureGates(ctx); err != nil {
				log.Printf("warning: kubevirt feature-gate migration: %v", err)
			}
		}
	}

	clusterMode, err := k3s.IsClusterMode()
	if err != nil {
		log.Printf("warning: check cluster-mode marker: %v", err)
	} else if clusterMode {
		if err := tiebreaker.ConfigApply(ctx, m.uuid); err != nil {
			log.Printf("warning: tie-breaker config apply: %v", err)
		}
		if err := tiebreaker.LonghornNodeReconcile(ctx, m.uuid); err != nil {
			log.Printf("warning: tie-breaker longhorn node: %v", err)
		}
	}
}

// containerdWatchdogActive keeps a second containerd watchdog from
// starting if containerd is reported ready again in the same daemon.
var containerdWatchdogActive atomic.Bool

// StartContainerdWatchdog restarts the user containerd whenever it has
// died, checking every healthCheckInterval until ctx ends. kubelet,
// image import, ctr and crictl all depend on it, and nothing else
// brings it back.
//
// Call it once containerd first answers, with the daemon's long-lived
// context, so it covers every later state. Tying it to RUNNING would
// miss the case it matters most for: a node that loses containerd while
// deploying or joining never becomes Ready, so it never reaches RUNNING.
func StartContainerdWatchdog(ctx context.Context) {
	if !containerdWatchdogActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer containerdWatchdogActive.Store(false)
		ticker := time.NewTicker(healthCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			// Holding the "wait" breakpoint stops the restart too, so
			// a node can be worked on by hand.
			state.WaitForItem(ctx, "wait")
			checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := prereqs.EnsureContainerd(checkCtx); err != nil {
				log.Printf("WARNING: containerd restart failed: %v", err)
			}
			cancel()
		}
	}()
}

// ---------------------------------------------------------------------------
// Cluster-config + user-override watchers
// ---------------------------------------------------------------------------

// withdrawalGrace is how long after the monitor starts a missing
// EdgeNodeClusterConfig is still taken for zedagent not having
// republished it yet rather than for the controller withdrawing it.
var withdrawalGrace = 3 * time.Minute

// clusterWithdrawn decides whether a missing EdgeNodeClusterStatus is a
// real withdrawal. Right after boot neither the status nor the config
// has been republished, so an absent config proves nothing until the
// grace period has passed; recheckAfter is then how long to wait before
// asking again.
func clusterWithdrawn(configPresent bool, sinceStart, grace time.Duration) (withdrawn bool, recheckAfter time.Duration) {
	if configPresent {
		return false, 0
	}
	if sinceStart < grace {
		return false, grace - sinceStart
	}
	return true, 0
}

// ClusterConfig watches EdgeNodeClusterStatus and the daemon's
// own KubeInitStatus topic, signalling single ↔ cluster
// transitions on restartCh. The FSM owns the actual transition
// runner; this loop only detects edges.
//
// The loop is fully event-driven:
//
//   - Boot phase: blocks on a KubeInitStatus subscription until
//     AllComponentsInitialized goes true. No polling.
//
//   - Steady state: wakes only on EdgeNodeClusterStatus pubsub
//     edges, and on ZbootStatus ones: until the running partition is
//     committed it defers every transition (nextClusterChange), and
//     the commit is what lets a deferred one through. Progressing an
//     in-flight join is not this loop's job — StartJoinWatchdog owns
//     that, because it has to keep running in states this monitor
//     never reaches.
//
// EdgeNodeClusterMode is read once from the on-disk marker at
// startup; from then on the loop tracks its own in-memory copy
// because it is the sole writer.
func ClusterConfig(ctx context.Context, restartCh chan<- RestartReason) error {
	log.Printf("cluster config monitor started")
	startedAt := time.Now()

	if err := waitForInitialized(ctx); err != nil {
		return err
	}

	encCh, cancelEnc := encstatus.Subscribe()
	defer cancelEnc()
	commitCh, cancelCommit := zbootstatus.Subscribe()
	defer cancelCommit()

	inClusterMode, err := state.IsMarked(state.EdgeNodeClusterMode)
	if err != nil {
		// A stat error on this marker is a hard fault: misreading
		// it would otherwise mis-fire either transition direction.
		return fmt.Errorf("check cluster-mode marker: %w", err)
	}
	w := &clusterWatch{
		inClusterMode: inClusterMode,
		startedAt:     startedAt,
		recheckCh:     make(chan struct{}, 1),
		setMode: func(on bool) error {
			if on {
				return state.Mark(state.EdgeNodeClusterMode)
			}
			return state.Unmark(state.EdgeNodeClusterMode)
		},
		signal: func(reason RestartReason, label string) {
			trySend(restartCh, reason, label)
		},
	}
	return w.run(ctx, encCh, commitCh)
}

// clusterWatch is ClusterConfig's loop: it looks at the cluster status on
// every change of it and of ZbootStatus, persists the cluster-mode marker
// through setMode and signals the transition. It is the marker's sole
// writer, so it tracks the marker in inClusterMode.
type clusterWatch struct {
	inClusterMode bool
	// deferLogged keeps a pending deferred change to one log line.
	deferLogged bool
	// startedAt and recheckCh time the withdrawal grace: a missing
	// config is not taken for a withdrawal before withdrawalGrace has
	// passed, and recheckCh wakes the loop to look again then.
	startedAt time.Time
	recheckCh chan struct{}
	setMode   func(on bool) error
	signal    func(reason RestartReason, label string)
}

func (w *clusterWatch) run(ctx context.Context, encCh, commitCh <-chan struct{}) error {
	w.evaluate()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-encCh:
			w.evaluate()
		case <-commitCh:
			w.evaluate()
		case <-w.recheckCh:
			w.evaluate()
		}
	}
}

func (w *clusterWatch) evaluate() {
	// ClusterStatusPresent folds file-missing and zero-UUID
	// delete into a single "no live cluster" answer. See its
	// doc for why os.Stat alone is wrong here.
	encExists, encErr := k3s.ClusterStatusPresent()
	if encErr != nil {
		log.Printf("warning: check EdgeNodeClusterStatus: %v", encErr)
		return
	}
	// zedagent publishes EdgeNodeClusterConfig and zedkube derives
	// EdgeNodeClusterStatus from it; right after boot neither has been
	// republished, so an absent config is taken for a withdrawal only
	// once withdrawalGrace has passed.
	withdrawn, recheckAfter := clusterWithdrawn(encconfig.Present(),
		time.Since(w.startedAt), withdrawalGrace)
	change := nextClusterChange(encExists, !withdrawn, w.inClusterMode,
		zbootstatus.CurrentPartitionCommitted())
	if change != clusterChangeDeferred {
		w.deferLogged = false
	}
	switch change {
	case clusterChangeDeferred:
		if !w.deferLogged {
			log.Printf("cluster config changed while the running partition is " +
				"not committed (or its state is not known yet) — acting on it once it is")
			w.deferLogged = true
		}
	case clusterWaitForZedkube:
		log.Printf("EdgeNodeClusterStatus missing but the cluster " +
			"config is present or not yet republished — waiting for zedagent/zedkube")
		if recheckAfter > 0 {
			time.AfterFunc(recheckAfter, func() {
				select {
				case w.recheckCh <- struct{}{}:
				default:
				}
			})
		}
	case clusterCheckQuorum:
		// Steady state, so the only thing left to notice is the
		// controller declaring a quorum recovery. Evaluate records
		// a baseline when nothing is owed, which is what lets a
		// node that was powered off across a change still see it.
		if _, needed, err := quorum.Evaluate(); err != nil {
			log.Printf("warning: evaluate quorum recovery: %v", err)
		} else if needed {
			w.signal(RestartQuorumRecovery, "quorum-recovery")
		}
	case clusterToSingle:
		log.Printf("EdgeNodeClusterStatus missing while in cluster mode — " +
			"signalling cluster→single transition")
		if err := w.setMode(false); err != nil {
			log.Printf("warning: unmark cluster mode: %v", err)
		}
		w.inClusterMode = false
		w.signal(RestartClusterToSingle, "cluster→single")
	case clusterToCluster:
		log.Printf("EdgeNodeClusterStatus found, node not in cluster mode — " +
			"signalling single→cluster transition")
		if err := w.setMode(true); err != nil {
			log.Printf("warning: mark cluster mode: %v", err)
		}
		w.inClusterMode = true
		w.signal(RestartSingleToCluster, "single→cluster")
	}
}

// clusterChange is what ClusterConfig makes of one look at the cluster
// status.
type clusterChange int

const (
	clusterNoChange clusterChange = iota
	// clusterChangeDeferred is a transition put off until the running
	// partition is committed.
	clusterChangeDeferred
	clusterWaitForZedkube
	clusterToSingle
	clusterToCluster
	// clusterCheckQuorum is the steady state of a clustered node: look
	// for a quorum recovery the controller declared.
	clusterCheckQuorum
)

// nextClusterChange decides what ClusterConfig does, from whether a live
// EdgeNodeClusterStatus exists, whether EdgeNodeClusterConfig is still
// present, whether the node is in cluster mode, and whether the running
// partition is committed.
//
// zedagent publishes EdgeNodeClusterConfig and zedkube derives
// EdgeNodeClusterStatus from it; on a reboot the two can be seconds
// apart. Config still present means the controller wants this node
// clustered and the status is merely late — converting then would throw
// away a live cluster membership and restore the pre-cluster /var/lib.
// Only a config that is gone (or zeroed) is a real withdrawal.
//
// Both transitions persist the cluster-mode marker, and until the running
// partition is committed EVE can fall back to the release the update
// replaced, which finds it: with the marker set and no transition run, a
// 17.x release crash-loops. So until the commit, from boot on and in every
// update test window, a transition waits; ClusterConfig looks again on
// the ZbootStatus change that reports the commit. No ZbootStatus yet
// counts as not committed.
func nextClusterChange(encExists, configPresent, inClusterMode, committed bool) clusterChange {
	var change clusterChange
	switch {
	case !encExists && inClusterMode && configPresent:
		return clusterWaitForZedkube
	case !encExists && inClusterMode:
		change = clusterToSingle
	case encExists && !inClusterMode:
		change = clusterToCluster
	case encExists && inClusterMode:
		// A quorum recovery resets the cluster: it waits for the
		// commit like a transition, but quietly, being no change yet.
		if !committed {
			return clusterNoChange
		}
		return clusterCheckQuorum
	default:
		return clusterNoChange
	}
	if !committed {
		return clusterChangeDeferred
	}
	return change
}

// waitForInitialized blocks until kubeinitstatus reports
// AllComponentsInitialized. Implemented as a one-time
// subscription wait so the cluster-config loop doesn't start
// polling the on-disk marker. Returns ctx.Err() on cancellation.
//
// The cache is seeded by main.go at startup from the on-disk
// marker, so a daemon restart past bootstrap returns immediately.
func waitForInitialized(ctx context.Context) error {
	if kubeinitstatus.Get().AllComponentsInitialized {
		return nil
	}
	ch, cancel := kubeinitstatus.Subscribe()
	defer cancel()
	for {
		if kubeinitstatus.Get().AllComponentsInitialized {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// trySend posts reason on ch if the channel has space; otherwise
// logs that a restart is already pending and drops the duplicate.
func trySend(ch chan<- RestartReason, reason RestartReason, label string) {
	select {
	case ch <- reason:
		log.Printf("signalled %s transition", label)
	default:
		log.Printf("restart channel full, %s transition already pending", label)
	}
}

// UserOverrides polls k3s.UserOverrideSrc and signals a
// restart when the file content changes. The actual sync work
// lives in k3s.ApplyUserOverrides; this loop just detects
// "something changed".
func UserOverrides(ctx context.Context, restartCh chan<- RestartReason) {
	log.Printf("user overrides monitor started")
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if applyUserOverride() {
			trySend(restartCh, RestartConfigChange, "user-override")
		}
		sleepCtx(ctx, overridePollInterval)
	}
}

// applyUserOverride wraps k3s.ApplyUserOverrides and reports
// whether the on-disk drop-in changed.
func applyUserOverride() bool {
	changed, err := k3s.ApplyUserOverrides()
	if err != nil {
		log.Printf("warning: apply user overrides: %v", err)
		return false
	}
	return changed
}

// ---------------------------------------------------------------------------
// Log rotation
// ---------------------------------------------------------------------------

// rotatedLogs are the log files this role copy-truncates: those whose
// writer cannot rotate them itself. The witness shares the log
// directory with the node's kube role but runs none of the components
// behind the other files, so it must leave them to that role. k3s and
// eve-bridge rotate their own file through lumberjack and must not be
// touched here: truncating a file a long-lived lumberjack holds open
// leaves a NUL-filled hole that trips the size check on every tick.
// multus.log is also lumberjack-written but stays here: its limits
// live in a ConfigMap applied once at first boot, so a 5 MB cap can
// only be enforced from this side, and each multus invocation is a
// short-lived process that reopens the file in append mode, which
// makes the truncate safe. The witness's k3s has no log redirect, so
// witness.log stays here too.
func rotatedLogs() []string {
	return role.Pick(
		[]string{
			"multus.log",
			"containerd-user.log",
		},
		[]string{"witness.log"},
	)
}

// RotateLogs copy-truncates each of this role's log files if it
// exceeds maxLogSize, then prunes k3s' own rotated archives.
func RotateLogs() {
	for _, name := range rotatedLogs() {
		rotateLogFile(filepath.Join(prereqs.KubeLogDir, name))
	}
	CleanExcessiveK3sLogs()
}

// RunLogRotation calls RotateLogs periodically until ctx is cancelled.
// The node role gets this through the Monitor; the witness has no
// Monitor and starts it directly.
func RunLogRotation(ctx context.Context) {
	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			RotateLogs()
		}
	}
}

// rotateLogFile rotates path → path.1 → path.2 → path.3 when path
// exceeds maxLogSize. The writer must hold path in O_APPEND mode so
// its next write lands at offset 0 after the truncate.
func rotateLogFile(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Size() <= maxLogSize {
		return
	}

	for i := 2; i >= 0; i-- {
		var src string
		if i == 0 {
			src = path
		} else {
			src = fmt.Sprintf("%s.%d", path, i)
		}
		dst := fmt.Sprintf("%s.%d", path, i+1)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if i == 0 {
			// The writer still has the active log open; copy
			// rather than rename so its fd stays valid.
			if err := streamCopy(src, dst); err != nil {
				log.Printf("warning: rotate-copy %s → %s: %v", src, dst, err)
			}
		} else if err := os.Rename(src, dst); err != nil {
			log.Printf("warning: rotate %s → %s: %v", src, dst, err)
		}
	}

	if err := os.Truncate(path, 0); err != nil {
		log.Printf("warning: truncate %s: %v", path, err)
		return
	}
	log.Printf("rotated log file %s (was %d bytes)", filepath.Base(path), info.Size())
}

// ---------------------------------------------------------------------------
// Kubeconfig sync
// ---------------------------------------------------------------------------

// lastKubeclientSrc is the content of state.K3sKubeconfig that the
// current kubeclient.Default() was built from, and kubeclientCancel
// stops that client's informer goroutines. Both are nil until
// rebuildKubeclientIfChanged first runs.
var (
	kubeclientMu      sync.Mutex
	lastKubeclientSrc []byte
	kubeclientCancel  context.CancelFunc
)

// SyncKubeconfig mirrors state.K3sKubeconfig into k3s.KubeconfigCopy
// when the source has changed, and rebuilds kubeclient.Default() when
// its content no longer matches what the running client was built
// from. Other components (registration, debug-user) consume the /run
// copy instead of reaching into /etc/rancher; kube-init's own
// subsystems consume kubeclient.Default() directly.
//
// A node joining a multi-node cluster can have its local k3s server
// regenerate its TLS material after initKubeclient already cached a
// client-go client against the old material. Left unhandled, every
// subsequent API call from kubeclient.Default() fails permanently
// with "certificate signed by unknown authority" -- which blocks node-
// label initialization and, transitively, the tie-breaker phase, since
// nothing else ever rebuilds that client.
func SyncKubeconfig(ctx context.Context) {
	srcData, err := os.ReadFile(state.K3sKubeconfig)
	if err != nil {
		return
	}

	if dstData, _ := os.ReadFile(k3s.KubeconfigCopy); string(dstData) != string(srcData) {
		if err := os.MkdirAll(filepath.Dir(k3s.KubeconfigCopy), 0755); err != nil {
			log.Printf("warning: mkdir for kubeconfig sync: %v", err)
		} else if err := os.WriteFile(k3s.KubeconfigCopy, srcData, 0600); err != nil {
			log.Printf("warning: kubeconfig sync failed: %v", err)
		} else {
			log.Printf("synced kubeconfig %s → %s",
				state.K3sKubeconfig, k3s.KubeconfigCopy)
		}
	}

	rebuildKubeclientIfChanged(ctx, srcData)
}

// rebuildKubeclientIfChanged replaces kubeclient.Default() with a
// client built from srcData when srcData differs from the content the
// running default client was built from. Tracked separately from the
// /run mirror above: a transient parse failure here must be retried on
// the next tick regardless of whether the mirror write already
// succeeded with that same content.
func rebuildKubeclientIfChanged(ctx context.Context, srcData []byte) {
	kubeclientMu.Lock()
	unchanged := lastKubeclientSrc != nil && string(lastKubeclientSrc) == string(srcData)
	kubeclientMu.Unlock()
	if unchanged {
		return
	}

	kc, err := kubeclient.New(state.K3sKubeconfig)
	if err != nil {
		log.Printf("warning: rebuild kubeclient after kubeconfig change: %v", err)
		return
	}
	kcCtx, cancel := context.WithCancel(ctx)
	kc.Start(kcCtx.Done())
	kubeclient.SetDefault(kc)
	log.Printf("kubeclient: rebuilt from %s after kubeconfig change", state.K3sKubeconfig)

	kubeclientMu.Lock()
	lastKubeclientSrc = srcData
	prevCancel := kubeclientCancel
	kubeclientCancel = cancel
	kubeclientMu.Unlock()
	if prevCancel != nil {
		// Stop the informer goroutines of the client this one replaces.
		// The very first rebuild has no predecessor to stop here, since
		// initKubeclient's own client is tracked only by
		// kubeclient.Default(), not by this cancel chain.
		prevCancel()
	}
}

// ---------------------------------------------------------------------------
// Internal goroutine wrappers
// ---------------------------------------------------------------------------

// StartClusterConfigMonitor runs the ClusterConfig loop for the
// daemon's lifetime, restarting it if it errors out.
//
// It is not part of the Monitor goroutine set, which lives only while
// the FSM is in RUNNING. Cluster-config edges must be observed from any
// state, in both directions:
//
//   - cluster→single: withdrawing the config makes EVE drop the node's
//     cluster IP, which takes k3s down within seconds. A node that is
//     not already in RUNNING when that lands can never get there
//     afterwards, so gating the watcher on RUNNING deadlocks the node —
//     the conversion that would repair it is the very thing it can no
//     longer notice. Observed: a joining node lost 10.244.244.4 three
//     seconds after the withdrawal and sat in WAIT_K3S_READY forever.
//
//   - single→cluster: same reasoning in reverse; a node still churning
//     towards Ready should not miss a cluster config that arrives
//     meanwhile.
//
// ctx must be the daemon's long-lived context. Restart signals go to
// restartCh, whose reader must likewise outlive RUNNING.
func StartClusterConfigMonitor(ctx context.Context, restartCh chan<- RestartReason) {
	go func() {
		for {
			err := ClusterConfig(ctx, restartCh)
			if ctx.Err() != nil {
				return
			}
			log.Printf("cluster config monitor error: %v — restarting in %v",
				err, clusterConfigRetryDelay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(clusterConfigRetryDelay):
			}
		}
	}()
}

func (m *Monitor) monitorUserOverridesLoop(ctx context.Context, restartCh chan<- RestartReason) {
	UserOverrides(ctx, restartCh)
}

func (m *Monitor) logRotationLoop(ctx context.Context) {
	RunLogRotation(ctx)
}

func (m *Monitor) kubeconfigSyncLoop(ctx context.Context) {
	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			SyncKubeconfig(ctx)
		}
	}
}

// ---------------------------------------------------------------------------
// Per-tick housekeeping helpers
// ---------------------------------------------------------------------------

// reapplyNodeLabels re-stamps the node-uuid label, the longhorn
// disk-config label, and the longhorn default-disks-config
// annotation. Marks NodeLabelsInitialized only after every piece
// has been verified to actually exist on the node.
//
// We verify the annotation separately from the labels because an
// annotation can fail silently (e.g. validating webhook strips it)
// while the kubectl exit code reports success — without an explicit
// annotation check we'd otherwise mark the node as initialized and
// never re-stamp.
//
// The node is addressed by state.ToK8sName(m.deviceName), the name k3s
// registers it under, not by the raw device name: an operator-chosen
// name such as "Dell-5810-3" is not a valid node name, and patching it
// fails with NotFound on every tick. Verification reads that same node
// back by exact name, so a different node whose name contains it as a
// substring cannot false-positive.
func (m *Monitor) reapplyNodeLabels(ctx context.Context) {
	if m.uuid == "" {
		// Without a UUID we can't apply or verify the
		// node-uuid label. The labels initialised flag stays
		// unset and the FSM/health tick will retry once uuid
		// is populated.
		log.Printf("reapply node labels: device UUID not yet available, skipping")
		return
	}
	// Merge-patch applies node-uuid + longhorn labels + longhorn
	// disks annotation in a single API call. The verification below
	// reads the persisted node object directly rather than re-querying
	// by label selector, avoiding a write-read race.
	disks, err := json.Marshal([]map[string]any{
		{"path": kubectlx.LonghornDefaultDiskPath, "allowScheduling": true},
	})
	if err != nil {
		log.Printf("warning: build longhorn disk-config annotation: %v", err)
		return
	}
	labelPatch, err := kubectlx.BuildMergeLabelPatch(
		map[string]string{
			"node-uuid":                            m.uuid,
			"node.longhorn.io/create-default-disk": "config",
		},
		map[string]string{
			"node.longhorn.io/default-disks-config": string(disks),
		},
	)
	if err != nil {
		log.Printf("warning: build reapply node labels patch: %v", err)
		return
	}
	nodeName := m.nodeName()
	nodes := kubeclient.Default().Clientset.CoreV1().Nodes()
	if _, err := nodes.Patch(ctx, nodeName,
		types.MergePatchType, labelPatch, metav1.PatchOptions{}); err != nil {
		log.Printf("warning: reapply node labels+annotation: %v", err)
		return
	}

	// Verification: read the node back and confirm every field is
	// present as we wrote it.
	n, err := nodes.Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		log.Printf("node labels verification failed for %s: %v", nodeName, err)
		return
	}
	if n.Labels["node-uuid"] != m.uuid ||
		n.Labels["node.longhorn.io/create-default-disk"] != "config" {
		log.Printf("node labels verification failed for %s", nodeName)
		return
	}
	if strings.TrimSpace(n.Annotations["node.longhorn.io/default-disks-config"]) == "" {
		log.Printf("node annotation verification failed for %s (value empty)",
			nodeName)
		return
	}

	log.Printf("node labels + annotation re-applied successfully")
	if err := state.Mark(state.NodeLabelsInitialized); err != nil {
		log.Printf("warning: mark node-labels initialized: %v", err)
	}
}

// reimportImages rebuilds the external-boot-image if it has gone
// missing from containerd (e.g. after a containerd reset). Most calls
// are a single image lookup.
//
// RT image re-imports are intentionally not handled in this
// package; they belong with the RT-specific code path.
func (m *Monitor) reimportImages(ctx context.Context) {
	if !m.installKubevirt {
		return
	}
	cc, err := m.getContainerd(ctx)
	if err != nil {
		log.Printf("warning: containerd client: %v", err)
		return
	}
	if err := images.EnsureExternalBootImage(ctx, cc, m.eveRelease); err != nil {
		log.Printf("warning: %v", err)
	}
}

// getContainerd returns the Monitor's shared containerd client,
// dialling it on first use. Callers must NOT Close it — Monitor.Stop
// owns the lifecycle.
//
// The dial is bounded: it runs in the health worker's tick, whose ctx
// has no deadline, so a containerd that died before the first dial
// would otherwise block every later tick.
func (m *Monitor) getContainerd(ctx context.Context) (*kubectlx.ContainerdClient, error) {
	m.containerdMu.Lock()
	defer m.containerdMu.Unlock()
	if m.containerd != nil {
		return m.containerd, nil
	}
	cc, err := images.DialContainerd(ctx, state.ContainerdSocket)
	if err != nil {
		return nil, err
	}
	m.containerd = cc
	return cc, nil
}

// assignMultusNodeIP regenerates the multus DaemonSet template
// with the local node's IP prefix. Used during a recovery tick
// when the rendered manifest is missing.
//
// Returns an error so the caller can skip the apply step when
// rendering failed — applying a missing or stale manifest would
// produce confusing kubectl errors on top of the render failure.
func (m *Monitor) assignMultusNodeIP() error {
	_, ip, err := components.DefaultInterfaceIPv4()
	if err != nil {
		return err
	}
	tmpl, err := os.ReadFile(components.MultusYAMLSrc)
	if err != nil {
		return fmt.Errorf("read multus template %s: %w",
			components.MultusYAMLSrc, err)
	}
	rendered := strings.ReplaceAll(string(tmpl),
		"IPAddressReplaceMe", ip+"/32")
	if err := os.WriteFile(components.MultusYAMLDst,
		[]byte(rendered), 0644); err != nil {
		return fmt.Errorf("write rendered multus %s: %w",
			components.MultusYAMLDst, err)
	}
	return nil
}

// applyMultus re-applies the rendered multus DaemonSet and
// touches the initialization marker on success.
func (m *Monitor) applyMultus(ctx context.Context) {
	kc := kubeclient.Default()
	nsClient := kc.Clientset.CoreV1().Namespaces()
	if _, err := nsClient.Get(ctx, "eve-kube-app", metav1.GetOptions{}); err != nil {
		if !apierrors.IsNotFound(err) {
			log.Printf("warning: get eve-kube-app namespace: %v", err)
			return
		}
		nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "eve-kube-app"}}
		if _, cErr := nsClient.Create(ctx, nsObj, metav1.CreateOptions{}); cErr != nil &&
			!apierrors.IsAlreadyExists(cErr) {
			log.Printf("warning: create eve-kube-app namespace: %v", cErr)
			return
		}
	}
	if err := kubectlx.ApplyFile(ctx, kc, components.MultusYAMLDst, kubectlx.ApplyOptions{}); err != nil {
		log.Printf("warning: apply multus: %v", err)
		return
	}
	if err := linkMultusIntoK3s(); err != nil {
		log.Printf("warning: link multus into k3s: %v", err)
		return
	}
	if err := state.Mark(state.MultusInitialized); err != nil {
		log.Printf("warning: mark multus initialized: %v", err)
		return
	}
	log.Printf("multus re-applied and initialized")
}

// checkForMultusLinkRequest honours an out-of-band "retouch the
// multus link" request file written by cluster-mode transitions.
func (m *Monitor) checkForMultusLinkRequest() {
	const requestFile = "/var/lib/request-retouch-multus"
	if _, err := os.Stat(requestFile); err != nil {
		return
	}
	if err := os.Remove(requestFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("warning: remove %s: %v", requestFile, err)
	}
	if err := linkMultusIntoK3s(); err != nil {
		log.Printf("warning: link multus into k3s: %v", err)
	}
}

// ensureDHCPRunning starts the CNI DHCP daemon when it has died
// between ticks. Steady-state recovery for the CNI DHCP daemon.
func (m *Monitor) ensureDHCPRunning() {
	if isDHCPRunning() {
		return
	}
	if _, err := os.Stat(components.DHCPSocket); err == nil {
		if err := os.Remove(components.DHCPSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("warning: remove stale DHCP socket: %v", err)
		}
	}
	cmd := exec.Command(components.DHCPBinary, "daemon")
	if err := cmd.Start(); err != nil {
		log.Printf("warning: start DHCP daemon: %v", err)
		return
	}
	pid := cmd.Process.Pid
	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("DHCP daemon (pid %d) exited: %v", pid, err)
		}
	}()
	log.Printf("DHCP daemon started (pid %d)", pid)
}

// copyCNIPluginsIfNeeded recopies CNI plugins into the legacy +
// modern bin dirs when either is empty. The kube container's
// /usr is restored from the read-only image layer on every
// restart, so the bin dirs can disappear unexpectedly.
func (m *Monitor) copyCNIPluginsIfNeeded() {
	if dirExists(prereqs.CNIBinDir) && dirExists(prereqs.OptCNIDir) {
		return
	}
	for _, dir := range []string{prereqs.CNIBinDir, prereqs.OptCNIDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Printf("warning: mkdir %s: %v", dir, err)
			return
		}
	}
	entries, err := os.ReadDir(prereqs.CNISrcDir)
	if err != nil {
		log.Printf("warning: read CNI src %s: %v", prereqs.CNISrcDir, err)
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		src := filepath.Join(prereqs.CNISrcDir, e.Name())
		data, err := os.ReadFile(src)
		if err != nil {
			log.Printf("warning: read CNI plugin %s: %v", src, err)
			continue
		}
		for _, dst := range []string{
			filepath.Join(prereqs.CNIBinDir, e.Name()),
			filepath.Join(prereqs.OptCNIDir, e.Name()),
		} {
			if err := os.WriteFile(dst, data, 0755); err != nil {
				log.Printf("warning: copy CNI plugin %s: %v", dst, err)
			}
		}
	}
	if data, err := os.ReadFile("/usr/bin/eve-bridge"); err == nil {
		for _, dst := range []string{
			filepath.Join(prereqs.CNIBinDir, "eve-bridge"),
			filepath.Join(prereqs.OptCNIDir, "eve-bridge"),
		} {
			if err := os.WriteFile(dst, data, 0755); err != nil {
				log.Printf("warning: copy eve-bridge to %s: %v", dst, err)
			}
		}
	}
	log.Printf("CNI plugins copied")
}

// ensureDebugUser keeps the /run copy of the debug user
// kubeconfig in sync with the persistent copy. Steady-state
// mirror only — initial cert generation is the FSM's
// responsibility.
func (m *Monitor) ensureDebugUser() {
	marked, err := state.IsMarked(state.DebugUserInitialized)
	if err != nil {
		log.Printf("warning: check debug-user marker: %v", err)
		return
	}
	if !marked {
		return
	}
	if _, err := os.Stat(components.RunUserYaml); err == nil {
		return
	}
	data, err := os.ReadFile(components.K3sUserYaml)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(components.RunUserYaml), 0755); err != nil {
		log.Printf("warning: mkdir for run user.yaml: %v", err)
		return
	}
	if err := os.WriteFile(components.RunUserYaml, data, 0600); err != nil {
		log.Printf("warning: copy user.yaml to run: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// streamCopy copies src → dst byte-by-byte through a 32 KiB buffer
// without allocating the full source into memory.
func streamCopy(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("copy %s → %s: %w", src, dst, err)
	}
	return nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// linkMultusIntoK3s creates the multus symlink in the k3s data
// dir when missing. Returns nil when the link is already correct.
// Non-ENOENT errors are surfaced so a half-finished state doesn't
// silently look like a successful no-op.
func linkMultusIntoK3s() error {
	switch _, err := os.Lstat(components.MultusLinkTarget); {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
	default:
		return fmt.Errorf("lstat %s: %w", components.MultusLinkTarget, err)
	}
	if err := os.MkdirAll(filepath.Dir(components.MultusLinkTarget), 0755); err != nil {
		return fmt.Errorf("mkdir for multus link: %w", err)
	}
	if err := os.Symlink(components.MultusLinkSource, components.MultusLinkTarget); err != nil {
		return fmt.Errorf("symlink %s -> %s: %w",
			components.MultusLinkTarget, components.MultusLinkSource, err)
	}
	return nil
}

// isDHCPRunning scans /proc for argv[0]=="dhcp" with "daemon" as
// a subsequent argv token. Tight basename match avoids false
// positives on dhcpcd/--daemon and similar.
func isDHCPRunning() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() || !isNumeric(entry.Name()) {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		argv0 := string(cmdline)
		if i := strings.IndexByte(argv0, 0); i >= 0 {
			argv0 = argv0[:i]
		}
		if filepath.Base(argv0) != "dhcp" {
			continue
		}
		full := string(cmdline)
		if strings.Contains(full, "\x00daemon\x00") ||
			strings.HasSuffix(full, "\x00daemon") {
			return true
		}
	}
	return false
}

func isNumeric(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// sleepCtx is a select-ctx-or-timer helper. Equivalent to a
// time.After plus a ctx.Done in a single call.
func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
