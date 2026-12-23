// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package components

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/assignableadapters"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
)

// Inputs of ReconcileNvidiaGPU. var so tests can redirect.
//
//   - NvidiaPlatformFile is written by pkg/nvidia for the platform it was
//     built for (nvidia-jp5, nvidia-jp6, nvidia-jp7, nvidia-gb, ai-generic). Its absence
//     means the image has no NVIDIA userland.
//   - NvidiaModuleDir exists while nvidia.ko is loaded.
//   - NvidiaCDISpecDirs are where containerd looks for CDI specs: Jetson
//     ships a static one in /etc/cdi, nv-init.sh generates the discrete-GPU
//     one in /run/cdi once NVML answers.
var (
	NvidiaPlatformFile = "/opt/vendor/nvidia/eve-platform"
	NvidiaModuleDir    = "/sys/module/nvidia"
	NvidiaCDISpecDirs  = []string{"/etc/cdi", "/run/cdi"}
	nvidiaManifestsSrc = manifestsSrc
)

// NvidiaGPUNodeLabel marks a node whose NVIDIA GPU is usable. The device
// plugin DaemonSet pkg/kube ships selects on it with the value "true".
const NvidiaGPUNodeLabel = "eve.lfedge.org/nvidia-gpu"

// nvidiaPluginManifestName is the device plugin manifest pkg/kube ships for
// every NVIDIA platform, and its name in the auto-deploy dir.
const nvidiaPluginManifestName = "nvidia-device-plugin.yml"

// nvidiaLegacyManifestGlob matches the versioned names older EVE versions
// staged the manifest under.
const nvidiaLegacyManifestGlob = "nvidia-device-plugin-*.yml"

// nvidiaCDIKind is the CDI kind NVIDIA's GPU specs declare.
const nvidiaCDIKind = "nvidia.com/gpu"

// Read and write NvidiaGPUNodeLabel on this node. var so tests run without
// an API server.
var (
	nvidiaGetNodeLabel = getOwnNodeNvidiaLabel
	nvidiaSetNodeLabel = setOwnNodeNvidiaLabel
)

// nvidiaAPICallBudget bounds each node Get and Patch the reconcile makes.
// client-go applies no client-side deadline, kube-init leaves
// rest.Config.Timeout unset (see apiCallBudget in k3s/readiness.go), and
// the health worker's context has no deadline either. Without a per-call
// bound a hung apiserver would park the serial health worker on this
// call, and every later tick behind it. var so tests can shorten it.
var nvidiaAPICallBudget = 10 * time.Second

// What decides which GPUs serve pods. var so tests can redirect.
//
//   - nvidiaAdapters is domainmgr's AssignableAdapters: a GPU domainmgr no
//     longer keeps in the host but that is still on nvidia is on its way to
//     vfio-pci, and the device plugin must let go of it first.
//   - nvidiaPCIDevicesDir is where the GPUs on nvidia are counted.
//   - the plugin pod calls act on the device plugin pods on this node.
var (
	nvidiaAdapters          = assignableadapters.Get
	nvidiaPCIDevicesDir     = "/sys/bus/pci/devices"
	nvidiaListPluginPods    = listOwnNvidiaPluginPods
	nvidiaAnnotatePluginPod = annotateNvidiaPluginPod
	nvidiaDeletePluginPod   = deleteNvidiaPluginPod
)

// NvidiaGPUSetAnnotation, on a device plugin pod, records the GPUs on nvidia
// when its container started ("<start>;<pci>,<pci>..."). The plugin counts
// the GPUs only when it starts, so the pod is restarted when the set changes.
const NvidiaGPUSetAnnotation = "eve.lfedge.org/nvidia-gpus"

const (
	nvidiaPluginNamespace = "kube-system"
	nvidiaPluginSelector  = "name=nvidia-device-plugin-ds"
)

// nvidiaPluginPod is a device plugin pod on this node; Started is zero while
// its container is not running.
type nvidiaPluginPod struct {
	Name       string
	Started    time.Time
	Annotation string
}

// The set of GPUs on nvidia kube-init last saw, and when it last changed.
var (
	nvidiaLastGPUSet    string
	nvidiaGPUSetChanged time.Time
)

// nvidiaLabelCleared latches once an image without an NVIDIA userland has
// confirmed the label is absent, so the tick costs nothing there afterwards.
var nvidiaLabelCleared bool

// ReconcileNvidiaGPU deploys the NVIDIA device plugin to the nodes that can
// run it. On an image with an NVIDIA userland it stages the plugin manifest;
// the DaemonSet selects nodes labelled
// NvidiaGPUNodeLabel=true, and each node labels only itself, while nvidia.ko
// is loaded and an NVIDIA CDI spec exists. Elsewhere the plugin pod could not
// start, and a kube-system pod that never becomes Ready holds kube-init's
// readiness wait.
//
// Same shape as ReconcileSRIOVManifests: idempotent, called on every
// steady-state tick. Running every tick is what lets a GPU or driver that
// comes up late, or a manifest shipped by an EVE update, take effect.
func ReconcileNvidiaGPU(ctx context.Context) error {
	return reconcileNvidiaGPU(ctx, manifestsDst)
}

// reconcileNvidiaGPU is the path-parameterised core of ReconcileNvidiaGPU.
func reconcileNvidiaGPU(ctx context.Context, manifestsDstDir string) error {
	present, err := nvidiaUserlandPresent()
	if err != nil {
		return err
	}
	if !present {
		return clearStaleNvidiaLabel(ctx)
	}
	if err := stageNvidiaPluginManifest(filepath.Join(nvidiaManifestsSrc, nvidiaPluginManifestName), manifestsDstDir); err != nil {
		return err
	}
	usable, err := nvidiaGPUUsable()
	if err != nil {
		return err
	}
	if usable {
		leaving, ready, err := nvidiaGPUsLeaving()
		if err != nil {
			return err
		}
		if len(leaving) > 0 {
			log.Printf("nvidia: GPUs %v are leaving the host; device plugin stopped until they have", leaving)
		}
		usable = ready && len(leaving) == 0
	}
	if err := reconcileNvidiaNodeLabel(ctx, usable); err != nil {
		return err
	}
	if !usable {
		return nil
	}
	return reconcileNvidiaPluginPods(ctx)
}

// nvidiaGPUsLeaving lists the GPUs domainmgr is moving to vfio-pci that are
// still on nvidia. ready is false until domainmgr has made its first decision,
// so the plugin never opens a GPU on its way out at boot. A GPU whose move
// failed is not waited for: it would keep every other GPU from pods.
func nvidiaGPUsLeaving() (leaving []string, ready bool, err error) {
	aa, ok := nvidiaAdapters()
	if !ok || !aa.Initialized {
		return nil, false, nil
	}
	for _, ib := range aa.IoBundleList {
		if !nvidiaBundleLeaving(ib) {
			continue
		}
		driver, err := pciDriver(ib.PciLong)
		if err != nil {
			return nil, false, err
		}
		if driver == "nvidia" {
			leaving = append(leaving, ib.PciLong)
		}
	}
	return leaving, true, nil
}

func nvidiaBundleLeaving(ib pillartypes.IoBundle) bool {
	return ib.PciLong != "" && !ib.KeepInHost && !ib.IsPCIBack &&
		ib.UsedByUUID == uuid.Nil && ib.Error.HardErrorString() == ""
}

// pciDriver is the driver a PCI device is bound to, "" for none.
func pciDriver(pci string) (string, error) {
	target, err := os.Readlink(filepath.Join(nvidiaPCIDevicesDir, pci, "driver"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read driver of %s: %w", pci, err)
	}
	return filepath.Base(target), nil
}

// nvidiaHostGPUSet lists, sorted and comma-separated, the NVIDIA display
// class devices (GPUs, not their audio functions) bound to nvidia.
func nvidiaHostGPUSet() (string, error) {
	entries, err := os.ReadDir(nvidiaPCIDevicesDir)
	if err != nil {
		return "", fmt.Errorf("list %s: %w", nvidiaPCIDevicesDir, err)
	}
	var gpus []string
	for _, e := range entries {
		dir := filepath.Join(nvidiaPCIDevicesDir, e.Name())
		vendor, _ := os.ReadFile(filepath.Join(dir, "vendor"))
		class, _ := os.ReadFile(filepath.Join(dir, "class"))
		if strings.TrimSpace(string(vendor)) != "0x10de" ||
			!strings.HasPrefix(strings.TrimSpace(string(class)), "0x03") {
			continue
		}
		if driver, err := pciDriver(e.Name()); err == nil && driver == "nvidia" {
			gpus = append(gpus, e.Name())
		}
	}
	sort.Strings(gpus)
	return strings.Join(gpus, ","), nil
}

func nvidiaPluginAnnotation(started time.Time, set string) string {
	return started.UTC().Format(time.RFC3339Nano) + ";" + set
}

// reconcileNvidiaPluginPods restarts the device plugin when the GPUs on
// nvidia are not the ones it counted when its container started. A container
// kube-init has not seen yet is recorded when it started after the last
// change kube-init saw, and restarted otherwise (it may have counted GPUs
// that have moved since, e.g. at boot, before domainmgr's first decision).
func reconcileNvidiaPluginPods(ctx context.Context) error {
	set, err := nvidiaHostGPUSet()
	if err != nil {
		return err
	}
	if set != nvidiaLastGPUSet || nvidiaGPUSetChanged.IsZero() {
		nvidiaLastGPUSet, nvidiaGPUSetChanged = set, time.Now()
	}
	pods, err := nvidiaListPluginPods(ctx)
	if err != nil {
		return err
	}
	for _, pod := range pods {
		if pod.Started.IsZero() {
			continue
		}
		want := nvidiaPluginAnnotation(pod.Started, set)
		recordedStart, _, _ := strings.Cut(pod.Annotation, ";")
		seen := recordedStart == pod.Started.UTC().Format(time.RFC3339Nano)
		switch {
		case seen && pod.Annotation == want:
		case !seen && pod.Started.After(nvidiaGPUSetChanged):
			if err := nvidiaAnnotatePluginPod(ctx, pod.Name, want); err != nil {
				return err
			}
		default:
			log.Printf("nvidia: restarting device plugin pod %s: GPUs on nvidia are now %q", pod.Name, set)
			if err := nvidiaDeletePluginPod(ctx, pod.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

func listOwnNvidiaPluginPods(ctx context.Context) ([]nvidiaPluginPod, error) {
	if !kubeclient.HasDefault() {
		return nil, errors.New("kube client not initialised yet")
	}
	node := readDeviceK8sName()
	if node == "" {
		return nil, errors.New("device name not yet available")
	}
	callCtx, cancel := context.WithTimeout(ctx, nvidiaAPICallBudget)
	defer cancel()
	list, err := kubeclient.Default().Clientset.CoreV1().Pods(nvidiaPluginNamespace).List(callCtx,
		metav1.ListOptions{LabelSelector: nvidiaPluginSelector, FieldSelector: "spec.nodeName=" + node})
	if err != nil {
		return nil, fmt.Errorf("list device plugin pods: %w", err)
	}
	var pods []nvidiaPluginPod
	for _, p := range list.Items {
		pod := nvidiaPluginPod{Name: p.Name, Annotation: p.Annotations[NvidiaGPUSetAnnotation]}
		for _, cs := range p.Status.ContainerStatuses {
			if cs.State.Running != nil {
				pod.Started = cs.State.Running.StartedAt.Time
			}
		}
		pods = append(pods, pod)
	}
	return pods, nil
}

func annotateNvidiaPluginPod(ctx context.Context, name, value string) error {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{NvidiaGPUSetAnnotation: value},
		},
	})
	if err != nil {
		return fmt.Errorf("build annotation patch: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, nvidiaAPICallBudget)
	defer cancel()
	if _, err := kubeclient.Default().Clientset.CoreV1().Pods(nvidiaPluginNamespace).Patch(callCtx,
		name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("annotate pod %s: %w", name, err)
	}
	return nil
}

func deleteNvidiaPluginPod(ctx context.Context, name string) error {
	callCtx, cancel := context.WithTimeout(ctx, nvidiaAPICallBudget)
	defer cancel()
	if err := kubeclient.Default().Clientset.CoreV1().Pods(nvidiaPluginNamespace).Delete(callCtx,
		name, metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("delete pod %s: %w", name, err)
	}
	return nil
}

// StageNvidiaManifest refreshes the staged device plugin manifest from the
// image, without touching the node label. It runs before k3s starts, so k3s
// applies the current manifest rather than the one an older EVE staged: the
// steady-state tick only runs once the system pods are Ready, and a stale
// manifest can keep the plugin pod from ever becoming Ready.
func StageNvidiaManifest() error {
	return stageNvidiaManifest(manifestsDst)
}

func stageNvidiaManifest(manifestsDstDir string) error {
	present, err := nvidiaUserlandPresent()
	if err != nil || !present {
		return err
	}
	return stageNvidiaPluginManifest(filepath.Join(nvidiaManifestsSrc, nvidiaPluginManifestName), manifestsDstDir)
}

// nvidiaUserlandPresent reports whether this image ships pkg/nvidia's
// userland, i.e. whether NvidiaPlatformFile exists and is readable.
func nvidiaUserlandPresent() (bool, error) {
	_, err := os.ReadFile(NvidiaPlatformFile)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", NvidiaPlatformFile, err)
	}
	return true, nil
}

// clearStaleNvidiaLabel drops a label left by an earlier image with an
// NVIDIA userland. The manifest it staged stays on /persist and keeps the
// DaemonSet, which schedules nothing without the label.
func clearStaleNvidiaLabel(ctx context.Context) error {
	if nvidiaLabelCleared {
		return nil
	}
	if err := reconcileNvidiaNodeLabel(ctx, false); err != nil {
		return err
	}
	nvidiaLabelCleared = true
	return nil
}

func stageNvidiaPluginManifest(src, manifestsDstDir string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	if _, err := os.Stat(manifestsDstDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Owned by the k3s server; the next tick retries.
			return nil
		}
		return fmt.Errorf("stat %s: %w", manifestsDstDir, err)
	}
	dst := filepath.Join(manifestsDstDir, nvidiaPluginManifestName)
	if err := copyIfChanged(dst, data, 0o644); err != nil {
		return fmt.Errorf("copy NVIDIA device plugin manifest: %w", err)
	}
	return removeLegacyNvidiaManifests(manifestsDstDir)
}

// removeLegacyNvidiaManifests drops manifests staged under a versioned name.
// They declare the same DaemonSet, so k3s would keep re-applying the stale
// one over the current one.
func removeLegacyNvidiaManifests(manifestsDstDir string) error {
	legacy, err := filepath.Glob(filepath.Join(manifestsDstDir, nvidiaLegacyManifestGlob))
	if err != nil {
		return fmt.Errorf("glob legacy NVIDIA manifests: %w", err)
	}
	for _, f := range legacy {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove legacy NVIDIA manifest: %w", err)
		}
		log.Printf("removed legacy NVIDIA manifest %s", f)
	}
	return nil
}

// nvidiaGPUUsable reports whether nvidia.ko is loaded and an NVIDIA CDI spec
// exists. That holds for integrated GPUs and discrete ones alike, whatever
// bus they sit on.
func nvidiaGPUUsable() (bool, error) {
	if _, err := os.Stat(NvidiaModuleDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", NvidiaModuleDir, err)
	}
	return nvidiaCDISpecPresent()
}

// nvidiaCDISpecPresent reports whether any spec in NvidiaCDISpecDirs declares
// the NVIDIA GPU kind. A missing dir holds no spec; any other failure to read
// one is an error, so a transient failure never takes the label away.
func nvidiaCDISpecPresent() (bool, error) {
	for _, dir := range NvidiaCDISpecDirs {
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("list %s: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return false, fmt.Errorf("read %s: %w", filepath.Join(dir, e.Name()), err)
			}
			if bytes.Contains(data, []byte(nvidiaCDIKind)) {
				return true, nil
			}
		}
	}
	return false, nil
}

func reconcileNvidiaNodeLabel(ctx context.Context, want bool) error {
	value, has, err := nvidiaGetNodeLabel(ctx)
	if err != nil {
		return fmt.Errorf("read node label %s: %w", NvidiaGPUNodeLabel, err)
	}
	if want == has && (!want || value == "true") {
		return nil
	}
	if err := nvidiaSetNodeLabel(ctx, want); err != nil {
		return fmt.Errorf("set node label %s=%v: %w", NvidiaGPUNodeLabel, want, err)
	}
	if want {
		log.Printf("labelled node %s=true: nvidia module loaded and NVIDIA CDI spec present", NvidiaGPUNodeLabel)
	} else {
		log.Printf("removed node label %s: no usable NVIDIA GPU", NvidiaGPUNodeLabel)
	}
	return nil
}

func ownNode() (typedcorev1.NodeInterface, string, error) {
	if !kubeclient.HasDefault() {
		return nil, "", errors.New("kube client not initialised yet")
	}
	name := readDeviceK8sName()
	if name == "" {
		return nil, "", errors.New("device name not yet available")
	}
	return kubeclient.Default().Clientset.CoreV1().Nodes(), name, nil
}

func getOwnNodeNvidiaLabel(ctx context.Context) (string, bool, error) {
	nodes, name, err := ownNode()
	if err != nil {
		return "", false, err
	}
	return getNodeNvidiaLabel(ctx, nodes, name)
}

func getNodeNvidiaLabel(ctx context.Context, nodes typedcorev1.NodeInterface,
	name string) (string, bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, nvidiaAPICallBudget)
	defer cancel()
	n, err := nodes.Get(callCtx, name, metav1.GetOptions{})
	if err != nil {
		return "", false, fmt.Errorf("get node %s: %w", name, err)
	}
	value, has := n.Labels[NvidiaGPUNodeLabel]
	return value, has, nil
}

func setOwnNodeNvidiaLabel(ctx context.Context, on bool) error {
	nodes, name, err := ownNode()
	if err != nil {
		return err
	}
	return patchNodeNvidiaLabel(ctx, nodes, name, on)
}

// patchNodeNvidiaLabel sets the label to "true", or removes it: a null
// value in a JSON merge patch deletes the key.
func patchNodeNvidiaLabel(ctx context.Context, nodes typedcorev1.NodeInterface,
	name string, on bool) error {
	var value any
	if on {
		value = "true"
	}
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"labels": map[string]any{NvidiaGPUNodeLabel: value},
		},
	})
	if err != nil {
		return fmt.Errorf("build label patch: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, nvidiaAPICallBudget)
	defer cancel()
	if _, err := nodes.Patch(callCtx, name, types.MergePatchType, patch,
		metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch node %s: %w", name, err)
	}
	return nil
}
