// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package components

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ktypes "k8s.io/apimachinery/pkg/types"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Kube-VIP manifest paths (baked into the kube container image), except for
// the ConfigMap, which is rendered from the controller's configuration.
const (
	kubevipSA = "/etc/kubevip-sa.yaml"
	kubevipCM = "/etc/kubevip-cm.yaml"
	kubevipDS = "/etc/kubevip-ds.yaml"

	kubevipConfigMapName = "kubevip"
	kubevipDaemonSetName = "kube-vip-ds"
	kubevipNamespace     = "kube-system"
)

var kubevipIfaceRE = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Indirections replaced by tests.
var (
	kubevipApply   = kubeVIPApply
	kubevipDelete  = kubeVIPDelete
	kubevipRestart = kubeVIPRestart
)

// kubeVIPConfigMap renders the ConfigMap read by the kube-vip cloud provider:
// the address pool its LoadBalancer services draw from and the interface the
// addresses are announced on. cidr is a comma-separated list of IPv4 CIDRs, as
// accepted by the cloud provider. See
// https://github.com/kube-vip/kube-vip-cloud-provider for the format.
func kubeVIPConfigMap(iface, cidr string) (string, error) {
	if !kubevipIfaceRE.MatchString(iface) {
		return "", fmt.Errorf("invalid interface name %q", iface)
	}
	for _, c := range strings.Split(cidr, ",") {
		ip, _, err := net.ParseCIDR(c)
		if err != nil || ip.To4() == nil {
			return "", fmt.Errorf("invalid IPv4 CIDR %q", c)
		}
	}
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: %s
  namespace: %s
data:
  # Global settings for all LoadBalancer services
  cidr-global: "%s"
  interface-global: "%s"
`, kubevipConfigMapName, kubevipNamespace, cidr, iface), nil
}

// kubeVIPApply applies the Kube-VIP service account, configmap, and
// daemonset. Order matters: SA + CM before DS so pod startup finds
// its config.
func kubeVIPApply(ctx context.Context, iface, cidr string) error {
	cm, err := kubeVIPConfigMap(iface, cidr)
	if err != nil {
		return err
	}
	if err := state.AtomicWriteFile(kubevipCM, []byte(cm), 0644); err != nil {
		return fmt.Errorf("write %s: %w", kubevipCM, err)
	}
	log.Printf("applying Kube-VIP resources (interface %s, pool %s)", iface, cidr)
	for _, f := range []string{kubevipSA, kubevipCM, kubevipDS} {
		if err := kubectlApply(ctx, f); err != nil {
			return fmt.Errorf("apply %s: %w", f, err)
		}
	}
	log.Printf("Kube-VIP resources applied")
	return nil
}

// kubeVIPDelete removes Kube-VIP resources in reverse-apply order
// (daemonset first so pods drain before the SA/CM disappear).
// The ConfigMap is deleted by name, not through its manifest file: that file
// is only rendered by kubeVIPApply, into the container's own filesystem, so it
// does not exist unless kubeVIPApply ran in this container.
// Per-resource delete failures are warnings, not errors: uninstall proceeds
// across stale state.
func kubeVIPDelete(ctx context.Context) error {
	log.Printf("deleting Kube-VIP resources")
	kc := kubeclient.Default()
	if err := kubectlx.DeleteFile(ctx, kc, kubevipDS); err != nil {
		log.Printf("warning: delete %s: %v", kubevipDS, err)
	}
	err := kc.Clientset.CoreV1().ConfigMaps(kubevipNamespace).Delete(
		ctx, kubevipConfigMapName, metav1.DeleteOptions{})
	if err != nil && !k8serrors.IsNotFound(err) {
		log.Printf("warning: delete configmap %s: %v", kubevipConfigMapName, err)
	}
	if err := kubectlx.DeleteFile(ctx, kc, kubevipSA); err != nil {
		log.Printf("warning: delete %s: %v", kubevipSA, err)
	}
	log.Printf("Kube-VIP resources deleted")
	return nil
}

// kubeVIPRestart restarts the pods of the kube-vip DaemonSet, the same way
// `kubectl rollout restart` does. They read the interface to announce on from
// the ConfigMap into an environment variable when they start, so applying a
// ConfigMap with another interface changes nothing for the running pods, and
// the DaemonSet itself is unchanged, so that no rollout follows.
func kubeVIPRestart(ctx context.Context) error {
	_, err := kubeclient.Default().Clientset.AppsV1().DaemonSets(kubevipNamespace).Patch(
		ctx, kubevipDaemonSetName, ktypes.MergePatchType,
		buildRestartPatch(time.Now()), metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("restart %s/%s: %w", kubevipNamespace, kubevipDaemonSetName, err)
	}
	return nil
}

// kubeVIPWanted returns the interface and the comma-separated address pools
// to configure kube-vip with. kube-vip announces on a single interface, so
// only the pools of the first interface are used; the others are returned as
// skipped.
func kubeVIPWanted(lbs []types.LBInterfaceConfig) (iface, cidrs string,
	skipped []types.LBInterfaceConfig) {

	if len(lbs) == 0 {
		return "", "", nil
	}
	iface = lbs[0].Interface
	var pools []string
	for _, lb := range lbs {
		if lb.Interface != iface {
			skipped = append(skipped, lb)
			continue
		}
		pools = append(pools, lb.IPPrefix)
	}
	return iface, strings.Join(pools, ","), skipped
}

// ReconcileKubeVIP applies or removes kube-vip so that it matches the load
// balancer the controller configured. zedkube publishes the resolved
// configuration in EdgeNodeClusterStatus.LBInterfaces on the bootstrap node
// only, so the other nodes never act.
//
// An empty LBInterfaces does not mean that the controller removed the load
// balancer: zedkube also leaves an entry out while it cannot resolve it (the
// port is not in the network status yet) or while it rejects it (the pool
// overlaps a local address). LBIPPrefixes, filled from the controller's
// configuration on every tick, tells the two apart: kube-vip is removed only
// when it is empty and is left as it is while an entry is unresolved.
//
// present is false until the first EdgeNodeClusterStatus is delivered; nothing
// is done then, as an absent status says nothing about the configuration.
// Called from the health worker's steady-state tick. Idempotent: the applied
// state is remembered in the state.KubeVIPApplied marker, so that a restart
// does not apply kube-vip again (the cloud provider fails on a second create
// of its ConfigMap), and a failed apply or delete is retried on the next tick.
// k3s.DiscardClusterState clears the marker together with the datastore the
// kube-vip objects are in.
func ReconcileKubeVIP(ctx context.Context, status types.EdgeNodeClusterStatus, present bool) error {
	return reconcileKubeVIP(ctx, status, present, string(state.KubeVIPApplied))
}

func reconcileKubeVIP(ctx context.Context, status types.EdgeNodeClusterStatus,
	present bool, stateFile string) error {

	if !present {
		return nil
	}
	iface, cidrs, skipped := kubeVIPWanted(status.LBInterfaces)
	if iface == "" && len(status.LBIPPrefixes) > 0 {
		return nil
	}
	want := strings.TrimSpace(iface + " " + cidrs)

	var applied string
	if data, err := os.ReadFile(stateFile); err == nil {
		applied = strings.TrimSpace(string(data))
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", stateFile, err)
	}
	if want == applied {
		return nil
	}

	if want != "" {
		for _, lb := range skipped {
			log.Printf("kube-vip: ignoring pool %s of interface %s, only one interface is supported",
				lb.IPPrefix, lb.Interface)
		}
		if err := kubevipApply(ctx, iface, cidrs); err != nil {
			return fmt.Errorf("apply kube-vip: %w", err)
		}
		if appliedIface, _, _ := strings.Cut(applied, " "); appliedIface != "" && appliedIface != iface {
			if err := kubevipRestart(ctx); err != nil {
				return fmt.Errorf("restart kube-vip: %w", err)
			}
		}
		return state.AtomicWriteFile(stateFile, []byte(want+"\n"), 0644)
	}
	if applied != "" {
		if err := kubevipDelete(ctx); err != nil {
			return fmt.Errorf("delete kube-vip: %w", err)
		}
		if err := os.Remove(stateFile); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
