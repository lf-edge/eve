// Copyright (c) 2024 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	netclientset "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/client/clientset/versioned"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/longhorn/longhorn-manager/k8s/pkg/client/clientset/versioned"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	kubevirtv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
)

const (
	// EVEKubeNameSpace : Kubernetes namespace used to deploy VMIs/Pods running
	// user applications.
	EVEKubeNameSpace = "eve-kube-app"
	// EVEkubeConfigFile : K3s config file path.
	EVEkubeConfigFile = "/run/.kube/k3s/k3s.yaml"
	// NetworkInstanceNAD : name of a (singleton) NAD used to define connection between
	// pod and (any) network instance.
	NetworkInstanceNAD = "network-instance-attachment"
	// VolumeCSIClusterStorageClass : CSI clustered storage class
	VolumeCSIClusterStorageClass = "longhorn"
	// VolumeCSIStorageClassReplicaPrefix : prefix for storage classes defining different replica counts
	VolumeCSIStorageClassReplicaPrefix = "lh-sc-rep"
	// VolumeCSILocalStorageClass : default local storage class
	VolumeCSILocalStorageClass = "local-path"
	// EVEAppDomainNameLbl is the label key applied to vmi/vmirs to associate it with the eve domain
	EVEAppDomainNameLbl = "App-Domain-Name"
	// KubevirtVMINameLbl is a label applied to a virt-launcher pod which contains the associated vmi object name
	KubevirtVMINameLbl = "vm.kubevirt.io/name"

	// TieBreakerNodeLbl is the label key applied to a kubernetes node
	TieBreakerNodeLbl = "tie-breaker-node"
	// TieBreakerNodeSet is the label value expected with the label TieBreakerNodeLbl
	TieBreakerNodeSet = "true"

	// DefaultLonghornScFullReplicaCount is the default replica count for a volume using the default
	// 'longhorn' StorageClass which can sustain a replica failure and still be redundant.
	DefaultLonghornScFullReplicaCount = 3

	// DefaultTieBreakerReplicaCount is the replica count for a tie breaker cluster using
	// the VolumeCSIStorageClassReplicaPrefix+"2" storage class.
	DefaultTieBreakerReplicaCount = 2

	// K3sConfigOverrideDir - default dir for k3s config override
	K3sConfigOverrideDir string = types.SealedDirName

	// K3sConfigOverrideFilename - path for controller defined k3s config additions and overridden keys
	K3sConfigOverrideFilename string = "k3s-user-override.yaml"
)

const (
	errorTime      = 3 * time.Minute
	warningTime    = 40 * time.Second
	kubeAPITimeout = 30 * time.Second
	// Bound the entire VMIRs reset workflow so failover does not sit in retry
	// loops indefinitely when virt-api is degraded or unavailable.
	detachUtilVmirsReplicaResetTimeout = 2 * time.Minute
)

// KubeAPITimeout returns the budget this package uses for a single k8s API
// call, so other packages (e.g. hypervisor) can bound their own k8s API
// calls with the same budget instead of redeclaring it.
func KubeAPITimeout() time.Duration {
	return kubeAPITimeout
}

// GetKubeConfig : Get handle to Kubernetes config
func GetKubeConfig() (*rest.Config, error) {
	// Build the configuration from the kubeconfig file
	config, err := clientcmd.BuildConfigFromFlags("", EVEkubeConfigFile)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// GetClientSet : Get handle to kubernetes clientset
func GetClientSet() (*kubernetes.Clientset, error) {

	// Build the configuration from the provided kubeconfig file
	config, err := GetKubeConfig()
	if err != nil {
		return nil, err
	}

	// Create the Kubernetes clientset
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	return clientset, nil
}

// GetNetClientSet : Get handle to kubernetes netclientset
func GetNetClientSet() (*netclientset.Clientset, error) {

	// Build the configuration from the provided kubeconfig file
	config, err := GetKubeConfig()
	if err != nil {
		return nil, err
	}

	// Create the Kubernetes netclientset
	nclientset, err := netclientset.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	return nclientset, nil
}

/* NOTE: This code is commented out instead of deleting, just to keep a reference in case
 * we decide to move back to using k8s API.
 *
// GetKubevirtClientSet : Get handle to kubernetes kubevirt clientset
func GetKubevirtClientSet(kubeconfig *rest.Config) (KubevirtClientset, error) {

	if kubeconfig == nil {
		c, err := GetKubeConfig()
		if err != nil {
			return nil, err
		}
		kubeconfig = c
	}

	config := *kubeconfig
	config.ContentConfig.GroupVersion = &kubevirtapi.GroupVersion
	config.APIPath = "/apis"
	config.NegotiatedSerializer = scheme.Codecs.WithoutConversion()
	config.UserAgent = rest.DefaultKubernetesUserAgent()

	coreClient, err := kubernetes.NewForConfig(&config)
	if err != nil {
		return nil, err
	}

	client, err := rest.RESTClientFor(&config)
	if err != nil {
		return nil, err
	}

	return &kubevirtClient{restClient: client, Clientset: coreClient}, nil
}
*/

// WaitForKubernetesOptions controls which optional components WaitForKubernetes
// blocks on, in addition to the API server and node becoming Ready.
// WaitForKubevirt and WaitForLonghorn are no-ops unless ClusterType is
// ClusterTypeReplicatedStorage. The caller is responsible for resolving
// ClusterType from its own EdgeNodeClusterConfig subscription.
type WaitForKubernetesOptions struct {
	// WaitForKubevirt waits for the KubeVirt CR to report Available=True.
	// Set by callers that launch VMs (e.g., domainmgr).
	WaitForKubevirt bool
	// WaitForLonghorn waits for the required Longhorn daemonsets to be Running
	// and Ready on this node. Set by callers that attach persistent volumes
	// (e.g., volumemgr).
	WaitForLonghorn bool
	// ComponentsGate, if set, is waited on before KubeVirt or Longhorn
	// are checked, so that neither is trusted while kube-init is still
	// upgrading the kube components.
	ComponentsGate *KubeComponentsGate
}

// WaitForKubernetes waits until the kubernetes API server is reachable, this
// node is Ready, and any optional components declared in opts are available.
// The caller supplies ClusterType in opts; this function does not create any
// pubsub subscriptions.
func WaitForKubernetes(agentName string, ps *pubsub.PubSub, stillRunning *time.Ticker,
	nodeName string, opts WaitForKubernetesOptions, alsoWatch ...pubsub.ChannelWatch) (err error) {

	var watches []pubsub.ChannelWatch
	stillRunningWatch := pubsub.ChannelWatch{
		Chan: reflect.ValueOf(stillRunning.C),
		Callback: func(_ interface{}) (exit bool) {
			ps.StillRunning(agentName, warningTime, errorTime)
			return false
		},
	}
	watches = append(watches, stillRunningWatch)

	checkTicker := time.NewTicker(5 * time.Second)
	startTime := time.Now()
	const maxWaitTime = 10 * time.Minute
	watches = append(watches, pubsub.ChannelWatch{
		Chan: reflect.ValueOf(checkTicker.C),
		Callback: func(_ interface{}) (exit bool) {
			currentTime := time.Now()
			if currentTime.Sub(startTime) > maxWaitTime {
				err = fmt.Errorf("time exceeded 10 minutes")
				return true
			}
			if _, err := os.Stat(EVEkubeConfigFile); err == nil {
				if _, err := GetKubeConfig(); err == nil {
					return true
				}
			}
			return false
		},
	})

	watches = append(watches, alsoWatch...)

	// Wait until the Kubernetes API server is reachable.
	pubsub.MultiChannelWatch(watches)

	if err != nil {
		return err
	}

	// Wait for the node to be Ready and for any optional components declared by opts.
	// nodeName is the caller-supplied EVE-k node name (from EdgeNodeInfo.DeviceName),
	// not os.Hostname().
	var nodeReadyErr error
	// Record the last failing sub-check; PollImmediate's timeout error alone does not say which of node/kubevirt/longhorn was unmet.
	var lastUnmet error
	doneCh := make(chan struct{}, 1)
	go func() {
		nodeReadyErr = wait.PollImmediate(time.Second, componentsReadyTimeout(opts), func() (bool, error) {
			// Read the kubeconfig on every try: kube-init writes it anew, with
			// a new CA, when the node joins or leaves a cluster, and a client
			// kept from before then fails TLS verification for good.
			config, err := GetKubeConfig()
			if err != nil {
				lastUnmet = fmt.Errorf("kubeconfig not readable: %w", err)
				return false, nil
			}
			client, err := kubernetes.NewForConfig(config)
			if err != nil {
				lastUnmet = fmt.Errorf("kube client: %w", err)
				return false, nil
			}
			if err := nodeReadyByName(client, nodeName); err != nil {
				lastUnmet = fmt.Errorf("node not ready: %w", err)
				return false, nil
			}
			if (opts.WaitForKubevirt || opts.WaitForLonghorn) &&
				!opts.ComponentsGate.Ready() {
				lastUnmet = errors.New("kube component update pass not finished")
				return false, nil
			}
			if opts.WaitForKubevirt {
				if err := waitForKubevirtReady(config); err != nil {
					lastUnmet = fmt.Errorf("kubevirt not ready: %w", err)
					return false, nil
				}
			}
			if opts.WaitForLonghorn {
				if err := checkLonghornReady(client, nodeName); err != nil {
					lastUnmet = fmt.Errorf("longhorn not ready: %w", err)
					return false, nil
				}
			}
			lastUnmet = nil
			return true, nil
		})
		doneCh <- struct{}{}
	}()

	watches = nil
	watches = append(watches, stillRunningWatch)
	watches = append(watches, pubsub.ChannelWatch{
		Chan: reflect.ValueOf(doneCh),
		Callback: func(_ interface{}) (exit bool) {
			return true
		},
	})
	watches = append(watches, alsoWatch...)
	pubsub.MultiChannelWatch(watches)
	if nodeReadyErr != nil && lastUnmet != nil {
		return fmt.Errorf("%w (last unmet condition: %v)", nodeReadyErr, lastUnmet)
	}
	return nodeReadyErr
}

// lhManagerDaemonset is the daemonset whose pod makes a node a Longhorn node:
// it registers the node, and Longhorn then gives it an instance manager and
// records its disks.
const lhManagerDaemonset = "longhorn-manager"

// daemonsetKeptOffNode reports whether the daemonset's node selector names a
// label the node carries with another value, as a tie-breaker node does for
// the daemonsets kept off it. A label the node does not carry at all is not
// taken for one: a node that has just joined is labelled a moment later, and
// must go on waiting for its pods.
func daemonsetKeptOffNode(ds *appsv1.DaemonSet, nodeLabels map[string]string) bool {
	for key, want := range ds.Spec.Template.Spec.NodeSelector {
		if got, ok := nodeLabels[key]; ok && got != want {
			return true
		}
	}
	return false
}

// LonghornRunsOnNode reports whether Longhorn is meant to run on the node. It
// is not where longhorn-manager is kept off by its node selector; storage then
// never becomes ready there, and waiting for it only delays the caller.
func LonghornRunsOnNode(nodeName string) (bool, error) {
	client, err := GetClientSet()
	if err != nil {
		return true, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	return longhornRunsOnNode(ctx, client, nodeName)
}

func longhornRunsOnNode(ctx context.Context, client kubernetes.Interface,
	nodeName string) (bool, error) {
	ds, err := client.AppsV1().DaemonSets(longhornNamespace).
		Get(ctx, lhManagerDaemonset, metav1.GetOptions{})
	if err != nil {
		return true, err
	}
	if len(ds.Spec.Template.Spec.NodeSelector) == 0 {
		return true, nil
	}
	node, err := client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return true, err
	}
	return !daemonsetKeptOffNode(ds, node.Labels), nil
}

func checkLonghornReady(client kubernetes.Interface, nodeName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	// First we'll gate on the longhorn daemonsets existing
	lhDaemonsets, err := client.AppsV1().DaemonSets("longhorn-system").
		List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("failed to list longhorn daemonsets: %v", err)
	}
	// Keep a running table of which expected Daemonsets exist
	var lhExpectedDaemonsets = map[string]bool{
		"longhorn-manager":    false,
		"longhorn-csi-plugin": false,
		"engine-image":        false,
	}
	// Check if each daemonset is running and ready on this node. Only the
	// expected daemonsets above gate readiness: anything else sharing the
	// namespace is not ours to judge, and a permanently unready stray would
	// otherwise block every volume on this node for as long as it exists.
	var nodeLabels map[string]string
	longhornNode := true
	for _, lhDaemonset := range lhDaemonsets.Items {
		lhDsName := lhDaemonset.GetName()
		expected := false
		for dsPrefix := range lhExpectedDaemonsets {
			if strings.HasPrefix(lhDsName, dsPrefix) {
				lhExpectedDaemonsets[dsPrefix] = true
				expected = true
			}
		}
		if !expected {
			continue
		}
		// A daemonset kept off this node has no pod to wait for here.
		if len(lhDaemonset.Spec.Template.Spec.NodeSelector) > 0 {
			if nodeLabels == nil {
				node, err := client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
				if err != nil {
					return fmt.Errorf("unable to get node %s: %v", nodeName, err)
				}
				nodeLabels = node.Labels
				if nodeLabels == nil {
					nodeLabels = map[string]string{}
				}
			}
			if daemonsetKeptOffNode(&lhDaemonset, nodeLabels) {
				if lhDsName == lhManagerDaemonset {
					longhornNode = false
				}
				continue
			}
		}

		var labelSelectors []string
		for dsLabelK, dsLabelV := range lhDaemonset.Spec.Template.Labels {
			labelSelectors = append(labelSelectors, dsLabelK+"="+dsLabelV)
		}
		pods, err := client.CoreV1().Pods("longhorn-system").List(ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName,
			LabelSelector: strings.Join(labelSelectors, ","),
		})
		if err != nil {
			return fmt.Errorf("unable to get daemonset pods on node: %v", err)
		}
		if len(pods.Items) != 1 {
			return fmt.Errorf("longhorn daemonset:%s missing on this node", lhDsName)
		}
		for _, pod := range pods.Items {
			if pod.Status.Phase != "Running" {
				return fmt.Errorf("daemonset:%s not running on node", lhDsName)
			}
			for _, podContainerState := range pod.Status.ContainerStatuses {
				if !podContainerState.Ready {
					return fmt.Errorf("daemonset:%s not ready on node", lhDsName)
				}
			}
		}
	}

	for dsPrefix, dsPrefixExists := range lhExpectedDaemonsets {
		if !dsPrefixExists {
			return fmt.Errorf("longhorn missing daemonset:%s", dsPrefix)
		}
	}

	// Without longhorn-manager the node gets no instance manager and no ready
	// disk, so the two gates below would never pass.
	if !longhornNode {
		return nil
	}
	if err := instanceManagerReady(ctx, nodeName); err != nil {
		return err
	}
	return diskStatusReady(ctx, nodeName)
}

// nodeReadyByName confirms this device's Kubernetes node object exists. nodeName is the
// EVE-k node name derived from EdgeNodeInfo.DeviceName (supplied by the caller) — the name
// k3s registered the node under — NOT os.Hostname() (the device UUID). Looking the node up
// by name avoids the node-uuid label indirection, which wedged the old lookup when a
// device's UUID changed and the label went stale.
func nodeReadyByName(client kubernetes.Interface, nodeName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	_, err := client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	return err
}

// WaitForLonghornReady blocks until all required Longhorn daemonsets are running
// and ready on this node, or until ctx is cancelled. It is safe to call from a
// worker goroutine; it never touches pubsub or the watchdog.
// All setup steps (kubeconfig, client, node name lookup) are retried inside the
// loop so that a slow k3s start after a reboot is handled transparently.
func WaitForLonghornReady(ctx context.Context, log *base.LogObject, nodeName string) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			// Retry kubeconfig and client setup each tick: k3s may not have written
			// the kubeconfig file yet if called early after a reboot.
			config, err := GetKubeConfig()
			if err != nil {
				log.Noticef("WaitForLonghornReady: kubeconfig not ready: %v", err)
				continue
			}
			client, err := kubernetes.NewForConfig(config)
			if err != nil {
				log.Noticef("WaitForLonghornReady: client error: %v", err)
				continue
			}
			if err := nodeReadyByName(client, nodeName); err != nil {
				log.Noticef("WaitForLonghornReady: node not ready: %v", err)
				continue
			}
			if err := checkLonghornReady(client, nodeName); err != nil {
				log.Noticef("WaitForLonghornReady: not ready yet: %v", err)
				continue
			}
			log.Noticef("WaitForLonghornReady: Longhorn is ready on node %s", nodeName)
			return nil
		}
	}
}

func waitForKubevirtReady(kubeConfig *rest.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	kvClient, err := kubecli.GetKubevirtClientFromRESTConfig(kubeConfig)
	if err != nil {
		return fmt.Errorf("could not get kubevirt client: %v", err)
	}
	kv, err := kvClient.KubeVirt("kubevirt").Get(ctx, "kubevirt", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("could not get KubeVirt CR: %v", err)
	}
	for _, cond := range kv.Status.Conditions {
		if cond.Type == kubevirtv1.KubeVirtConditionAvailable && cond.Status == corev1.ConditionTrue {
			return nil
		}
	}
	return fmt.Errorf("KubeVirt CR not yet Available")
}

// WaitForPVCReady : Loop until PVC is ready for timeout
func WaitForPVCReady(pvcName string, log *base.LogObject) error {
	clientset, err := GetClientSet()
	if err != nil {
		log.Errorf("WaitForPVCReady failed to get clientset err %v", err)
		return err
	}

	i := 10
	var count int
	var err2 error
	for {
		pvcs, err := clientset.CoreV1().PersistentVolumeClaims(EVEKubeNameSpace).
			List(context.Background(), metav1.ListOptions{})
		if err != nil {
			log.Errorf("GetPVCInfo failed to list pvc info err %v", err)
			err2 = err
		} else {

			count = 0
			for _, pvc := range pvcs.Items {
				pvcObjName := pvc.ObjectMeta.Name
				if strings.Contains(pvcObjName, pvcName) {
					count++
					log.Noticef("WaitForPVCReady(%d): get pvc %s", count, pvcObjName)
				}
			}
			if count == 1 {
				return nil
			}
		}
		i--
		if i <= 0 {
			break
		}
		time.Sleep(5 * time.Second)
	}

	return fmt.Errorf("WaitForPVCReady: time expired count %d, err %v", count, err2)
}

// CleanupStaleVMIRs : delete all VMI replica sets on single node. Used by domainmgr on startup.
// There are two replica set types.
// 1) vmirs (VM replica sets)
// 2) podrs (Pod replica sets, basically native containers)
// Iterate through all replicasets and delete those.
func CleanupStaleVMIRs() (int, error) {
	// Only wait for kubevirt if we are not in base-k3s mode.
	if err := registrationAppliedToCluster(); err == nil {
		// In base k3s mode, pillar not deploying kubevirt VM app instances
		return 0, nil
	}

	kubeconfig, err := GetKubeConfig()
	if err != nil {
		return 0, fmt.Errorf("couldn't get the Kube Config: %v", err)
	}

	virtClient, err := kubecli.GetKubevirtClientFromRESTConfig(kubeconfig)
	if err != nil {
		return 0, fmt.Errorf("couldn't get the Kube client Config: %v", err)
	}

	ctx := context.Background()

	// get a list of our VM replica sets
	vmrsList, err := virtClient.ReplicaSet(EVEKubeNameSpace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, fmt.Errorf("couldn't get the Kubevirt VM replcia sets: %v", err)
	}

	var count int
	for _, vmirs := range vmrsList.Items {

		if err := virtClient.ReplicaSet(EVEKubeNameSpace).Delete(ctx, vmirs.ObjectMeta.Name, metav1.DeleteOptions{}); err != nil {
			return count, fmt.Errorf("delete vmirs error: %v", err)
		}
		count++
	}

	// Get list of native container pods replica sets
	podrsList, err := virtClient.AppsV1().ReplicaSets(EVEKubeNameSpace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return count, fmt.Errorf("couldn't get the pod replica sets: %v", err)
	}

	for _, podrs := range podrsList.Items {

		err := virtClient.AppsV1().ReplicaSets(EVEKubeNameSpace).Delete(ctx, podrs.ObjectMeta.Name, metav1.DeleteOptions{})
		if err != nil {
			return count, fmt.Errorf("delete podrs error: %v", err)
		}
		count++
	}

	return count, nil
}

// DeleteControlPlanePodsOnNode : handle unresponsive/unreachable node
// - delete all control plane pods for kubevirt and longhorn-system
// - update kubevirt label and annotation placed on node for scheduling/VMI ready state.
func DeleteControlPlanePodsOnNode(log *base.LogObject, kubernetesHostName string, wdFunc func()) {
	if log == nil {
		return
	}
	if wdFunc == nil {
		wdFunc = func() {}
	}
	if kubernetesHostName == "" {
		log.Errorf("kubernetesHostName is required!")
		return
	}

	config, err := GetKubeConfig()
	if err != nil {
		log.Errorf("can't get kubeconfig %v", err)
		return
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Errorf("can't get clientset %v", err)
		return
	}

	log.Noticef("cleaning up control plane pods on host:%s", kubernetesHostName)

	// 1. Is the node unreachable?
	getCtx, getCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	node, err := clientset.CoreV1().Nodes().Get(getCtx, kubernetesHostName, metav1.GetOptions{})
	getCancel()
	if (err != nil) || (node == nil) {
		log.Errorf("can't get node:%s object err:%v", kubernetesHostName, err)
		return
	}
	if !kubeNodeNotReporting(log, node) {
		log.Errorf("node:%s NOT declared unreachable long enough to force delete all kubevirt pods", kubernetesHostName)
		return
	}

	// 2. Modify kubevirt heartbeat to allow vmi to be marked not Ready
	node.Labels["kubevirt.io/schedulable"] = "false"
	heartbeatTs := time.Now().UTC().Format(time.RFC3339)
	node.Annotations["kubevirt.io/heartbeat"] = heartbeatTs
	log.Noticef("node:%s marking kubevirt label unschedulable and heartbeat to:%s", kubernetesHostName, heartbeatTs)
	updCtx, updCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	_, err = clientset.CoreV1().Nodes().Update(updCtx, node, metav1.UpdateOptions{})
	updCancel()
	if err != nil {
		log.Errorf("node:%s unable to update kubevirt label and annotation err:%v", kubernetesHostName, err)
	}

	log.Noticef("node:%s IS declared unreachable long enough to force delete all kubevirt pods", kubernetesHostName)

	// 3. find all the kubevirt pods on this node
	wdFunc()
	listCtx, listCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	pods, err := clientset.CoreV1().Pods("kubevirt").List(listCtx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + kubernetesHostName,
	})
	listCancel()
	if err != nil {
		log.Errorf("can't get node:%s object err:%v", kubernetesHostName, err)
		return
	}

	// 3. Delete them all !
	// https://kubevirt.io/user-guide/cluster_admin/unresponsive_nodes/#deleting-stuck-vmis-when-the-whole-node-is-unresponsive
	// The length of this list should be max 4 (depending on scheduling): virt-api, virt-controller, virt-handler, virt-operator
	for _, pod := range pods.Items {
		podName := pod.ObjectMeta.Name

		log.Noticef("deleting kubevirt pod:%s", podName)

		gracePeriod := int64(0)
		propagationPolicy := metav1.DeletePropagationForeground
		delCtx, delCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		err = clientset.CoreV1().Pods("kubevirt").Delete(delCtx, podName,
			metav1.DeleteOptions{
				GracePeriodSeconds: &gracePeriod,
				PropagationPolicy:  &propagationPolicy,
			})
		delCancel()
		if err != nil {
			log.Errorf("can't delete pod:%s err:%v", podName, err)
		}
		wdFunc()
	}

	log.Noticef("node:%s IS declared unreachable long enough to force delete all longhorn-system pods", kubernetesHostName)
	// 4. find all the kubevirt pods on this node
	lhListCtx, lhListCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	pods, err = clientset.CoreV1().Pods("longhorn-system").List(lhListCtx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + kubernetesHostName,
	})
	lhListCancel()
	if err != nil {
		log.Errorf("can't get node:%s object err:%v", kubernetesHostName, err)
		return
	}

	// 5. Delete them all !
	for _, pod := range pods.Items {
		podName := pod.ObjectMeta.Name

		log.Noticef("deleting longhorn-system pod:%s", podName)

		gracePeriod := int64(0)
		propagationPolicy := metav1.DeletePropagationForeground
		delCtx, delCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		err = clientset.CoreV1().Pods("longhorn-system").Delete(delCtx, podName,
			metav1.DeleteOptions{
				GracePeriodSeconds: &gracePeriod,
				PropagationPolicy:  &propagationPolicy,
			})
		delCancel()
		if err != nil {
			log.Errorf("Can't delete pod:%s err:%v", podName, err)
		}
		wdFunc()
	}
	return

}

func vmirsReplicaCountSet(ctx context.Context, log *base.LogObject, vmiRsName string, replicaCount int) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	config, err := GetKubeConfig()
	if err != nil {
		log.Errorf("vmirsReplicaCountSet: can't get kubeconfig %v", err)
		return err
	}

	kvClientset, err := kubecli.GetKubevirtClientFromRESTConfig(config)
	if err != nil {
		log.Errorf("vmirsReplicaCountSet couldn't get the Kube client Config: %v", err)
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, kubeAPITimeout)
	defer cancel()
	vmirs, err := kvClientset.ReplicaSet(EVEKubeNameSpace).Get(reqCtx, vmiRsName, metav1.GetOptions{})
	if err != nil {
		log.Noticef("vmirsReplicaCountSet couldn't get vmirs:%s err:%v", vmiRsName, err)
		return err
	}

	reps := int32(replicaCount)
	vmirs.Spec.Replicas = &reps
	_, err = kvClientset.ReplicaSet(EVEKubeNameSpace).Update(reqCtx, vmirs, metav1.UpdateOptions{})
	if err != nil {
		log.Noticef("vmirsReplicaCountSet vmirs:%s scaled to %d err:%v", vmiRsName, replicaCount, err)
		return err
	}
	log.Noticef("vmirsReplicaCountSet complete for vmirs:%s", vmiRsName)
	return nil
}

// DetachUtilVmirsReplicaReset manages retries around scaling down and back up the replica
// count of a vmirs to push the control plane into scheduling a new vmi.
// wdFunc is kicked on each try, since the retries run on the caller's loop.
func DetachUtilVmirsReplicaReset(log *base.LogObject, vmiRsName string, wdFunc func()) (err error) {
	if wdFunc == nil {
		wdFunc = func() {}
	}
	ctx, cancel := context.WithTimeout(context.Background(), detachUtilVmirsReplicaResetTimeout)
	defer cancel()

	vmiRsResetMaxTries := 60
	// Retries to handle connection issues to virt-api
	for vmiRsResetTry := 1; vmiRsResetTry <= vmiRsResetMaxTries; vmiRsResetTry++ {
		if err := ctx.Err(); err != nil {
			log.Errorf("DetachOldWorkload vmirs scale reset canceled for vmirs:%s err:%v", vmiRsName, err)
			return err
		}
		wdFunc()

		time.Sleep(time.Second)

		err = vmirsReplicaCountSet(ctx, log, vmiRsName, 0)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				log.Errorf("DetachOldWorkload aborting vmirs scale reset for %s after timeout scaling to 0: %v", vmiRsName, err)
				return err
			}
			log.Errorf("DetachOldWorkload retrying scale:%s to 0 err:%v", vmiRsName, err)
			time.Sleep(2 * time.Second)
			continue
		}

		wdFunc()
		err = vmirsReplicaCountSet(ctx, log, vmiRsName, 1)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				log.Errorf("DetachOldWorkload aborting vmirs scale reset for %s after timeout scaling to 1: %v", vmiRsName, err)
				return err
			}
			log.Errorf("DetachOldWorkload retrying scale:%s to 1 err:%v", vmiRsName, err)
			time.Sleep(2 * time.Second)
			continue
		}
		log.Noticef("DetachOldWorkload vmirs:%s scale reset", vmiRsName)
		return nil
	}
	err = fmt.Errorf("DetachOldWorkload vmirs scale reset timeout for vmirs:%s", vmiRsName)
	log.Errorf("%v", err)
	return err
}

// GetVmiRsName returns the replicated VMI object name, the parent of a vmi
func GetVmiRsName(log *base.LogObject, appDomainName string) (string, error) {
	podList, err := GetVirtLauncherPods(log, appDomainName)
	if err != nil {
		return "", err
	}
	if len(podList.Items) == 0 {
		return "", fmt.Errorf("No pods found for appDomainName:%s", appDomainName)
	}
	// All virt-launcher pods will have the same vmirs, just pick the first one.
	pod := podList.Items[0]
	vmiName := ""
	val, lblExists := pod.ObjectMeta.Labels[KubevirtVMINameLbl]
	if lblExists {
		vmiName = val
	}

	//
	// Kubernetes and kubevirt api handles
	//
	config, err := GetKubeConfig()
	if err != nil {
		log.Errorf("GetVmiRsName: can't get kubeconfig %v", err)
		return "", err
	}
	kvClientset, err := kubecli.GetKubevirtClientFromRESTConfig(config)
	if err != nil {
		log.Errorf("GetVmiRsName couldn't get the Kube client Config: %v", err)
		return "", err
	}

	vmiRsName := ""
	vmiCtx, vmiCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer vmiCancel()
	vmi, err := kvClientset.VirtualMachineInstance(EVEKubeNameSpace).Get(vmiCtx, vmiName, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	if len(vmi.ObjectMeta.OwnerReferences) > 0 {
		vmiRsName = vmi.ObjectMeta.OwnerReferences[0].Name
	}
	return vmiRsName, nil
}

// GetVirtLauncherPods returns all virt-launcher pods associated with a VMI which is labeled for
// the App-Domain-Name supplied.  There can be more than one pod if one has recently failed and
// a new copy is currently scheduled (eg. app failover after a node becomes unreachable).
func GetVirtLauncherPods(log *base.LogObject, appDomainName string) (*corev1.PodList, error) {
	//
	// Setup Handles to kubernetes
	//
	config, err := GetKubeConfig()
	if err != nil {
		log.Errorf("GetVmiName: can't get kubeconfig %v", err)
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Errorf("GetVmiName: can't get clientset %v", err)
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	vlPods, err := clientset.CoreV1().Pods(EVEKubeNameSpace).List(ctx, metav1.ListOptions{
		LabelSelector: "kubevirt.io=virt-launcher," + EVEAppDomainNameLbl + "=" + appDomainName,
	})
	return vlPods, err
}

func kubeNodeNotReporting(log *base.LogObject, node *corev1.Node) (notreporting bool) {
	for _, condition := range node.Status.Conditions {
		if condition.Type != "Ready" {
			continue
		}
		// Found the ready condition
		if condition.Status == "True" {
			log.Errorf("DetachOldWorkload: returning due to node:%s health Ready", node.ObjectMeta.Name)
			notreporting = false
			return notreporting
		}

		if condition.Message != "Kubelet stopped posting node status." {
			log.Errorf("DetachOldWorkload: node:%s not reporting in", node.ObjectMeta.Name)
			notreporting = false
			return notreporting
		}
	}
	notreporting = true
	return notreporting
}

// TryFastDeleteVmi force-deletes a VMI with 0 grace period, stripping
// finalizers first so the delete does not hang when the kubevirt control
// plane is impaired.
func TryFastDeleteVmi(log *base.LogObject, kvClientset kubecli.KubevirtClient, vmiName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()

	vmi, err := kvClientset.VirtualMachineInstance(EVEKubeNameSpace).Get(ctx, vmiName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	// VMI deletion can get stuck when the kubevirt control plane has been interrupted
	// by some failover breaking access to a kubevirt api pod, remove finalizers and force the delete
	vmi.ObjectMeta.Finalizers = []string{}
	_, err = kvClientset.VirtualMachineInstance(vmi.ObjectMeta.Namespace).Update(ctx, vmi, metav1.UpdateOptions{})
	if err != nil {
		// Not fatal, just means the delete may take longer to process
		// Don't return an error here and disrupt the failover process
		log.Errorf("DetachOldWorkload vmi:%s finalizer update result err:%v", vmiName, err)
	}

	// Policy for all deletes in the failover path
	gracePeriod := int64(0)
	propagationPolicy := metav1.DeletePropagationForeground
	return kvClientset.VirtualMachineInstance(EVEKubeNameSpace).Delete(ctx, vmiName,
		metav1.DeleteOptions{
			GracePeriodSeconds: &gracePeriod,
			PropagationPolicy:  &propagationPolicy,
		})
}

func getPodsLhVols(pod *corev1.Pod, wdFunc func()) (lhVolNames []string, err error) {
	if pod == nil {
		return nil, fmt.Errorf("getPodsLhVols: nil pod")
	}

	config, err := GetKubeConfig()
	if err != nil {
		return nil, fmt.Errorf("getPodsLhVols: can't get kubeconfig %v", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("getPodsLhVols: can't get clientset %v", err)
	}

	for _, vol := range pod.Spec.Volumes {
		if vol.PersistentVolumeClaim == nil {
			continue
		}
		pvcName := vol.PersistentVolumeClaim.ClaimName

		wdFunc()
		pvcCtx, pvcCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		pvc, err := clientset.CoreV1().PersistentVolumeClaims(EVEKubeNameSpace).Get(pvcCtx, pvcName, metav1.GetOptions{})
		pvcCancel()
		if err != nil {
			return nil, fmt.Errorf("getPodsLhVols: can't get pod:%s PVC:%s err:%v", pod.ObjectMeta.Name, pvcName, err)
		}
		if pvc.ObjectMeta.Annotations["volume.kubernetes.io/storage-provisioner"] != "driver.longhorn.io" {
			continue
		}
		lhVolNames = append(lhVolNames, pvc.Spec.VolumeName)
	}
	return lhVolNames, nil
}

// failoverVolSummary records how many replicas of a longhorn volume remain
// after the failed node's replicas are deleted. desired is 0 when unknown.
// failedNodeReplicas are the replicas to delete, from the same list the
// decision was made on.
type failoverVolSummary struct {
	name               string
	survivors          int
	desired            int
	failedNodeReplicas []string
}

// failoverStorageDecision is the result of evalFailoverStorage.
// reason is set when proceed is false.
type failoverStorageDecision struct {
	proceed bool
	reason  string
	vols    []failoverVolSummary
}

// evalFailoverStorage decides whether every longhorn volume in lhVolNames keeps
// at least one replica safe to run on after the replicas on failedNode are deleted.
// Anything not proven safe, including any replica list error, does not proceed.
// A volume get error only leaves desired unknown, it does not block.
// An empty lhVolNames proceeds: the app has no longhorn storage to protect.
func evalFailoverStorage(log *base.LogObject, lhVolNames []string, failedNode string,
	lhReplicas lhReplicaLister, lhVols lhVolumeGetter, wdFunc func(),
) failoverStorageDecision {
	var vols []failoverVolSummary
	for _, lhVolName := range lhVolNames {
		wdFunc()
		listCtx, listCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		repList, err := lhReplicaListInner(listCtx, lhReplicas, "", lhVolName)
		listCancel()
		if err != nil {
			return failoverStorageDecision{reason: fmt.Sprintf("vol:%s replica list failed: %v", lhVolName, err)}
		}
		survivors := lhVolSurvivingReplicas(log, repList, failedNode)
		if len(survivors) == 0 {
			return failoverStorageDecision{reason: fmt.Sprintf("vol:%s has no replica safe to keep off failedNode:%s", lhVolName, failedNode)}
		}
		summary := failoverVolSummary{name: lhVolName, survivors: len(survivors)}
		for _, r := range repList.Items {
			if r.Spec.NodeID == failedNode {
				summary.failedNodeReplicas = append(summary.failedNodeReplicas, r.ObjectMeta.Name)
			}
		}
		wdFunc()
		getCtx, getCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		lhVol, err := lhVols.Get(getCtx, lhVolName, metav1.GetOptions{})
		getCancel()
		if err != nil {
			log.Warnf("evalFailoverStorage vol:%s can't get desired replica count: %v", lhVolName, err)
		} else if lhVol != nil {
			summary.desired = lhVol.Spec.NumberOfReplicas
		}
		vols = append(vols, summary)
	}
	return failoverStorageDecision{proceed: true, vols: vols}
}

// DetachOldWorkload is used when EVE detects a node is no longer reachable and was running a VM app instance
// This function will find the storage attached to that workload and detach it so that the VM app instance
// can be started on a remaining ready node.
// Caller is required to detect the VM app instances which
func DetachOldWorkload(log *base.LogObject, failedNodeName string, appDomainName string, wdFunc func()) {
	detachStart := time.Now()
	if log == nil {
		return
	}
	if failedNodeName == "" {
		log.Errorf("DetachOldWorkload: a node name is required")
		return
	}
	if appDomainName == "" {
		log.Errorf("DetachOldWorkload: an app domain name is required")
		return
	}
	if wdFunc == nil {
		log.Errorf("DetachOldWorkload missing watchdog func")
		return
	}

	log.Noticef("DetachOldWorkload node:%s appDomainName:%s", failedNodeName, appDomainName)

	// Setup handles
	config, err := GetKubeConfig()
	if err != nil {
		log.Errorf("DetachOldWorkload: can't get kubeconfig %v", err)
		return
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Errorf("DetachOldWorkload: can't get clientset %v", err)
		return
	}
	kvClientset, err := kubecli.GetKubevirtClientFromRESTConfig(config)
	if err != nil {
		log.Errorf("DetachOldWorkload couldn't get the Kube client Config: %v", err)
		return
	}

	// 1. Determine list of virt-launcher pods on the node
	//
	// The Pod lookup MUST be completed with List()
	// A pod which has been terminating long enough to the point of 'tombstone'
	// may just return NotFound and no object
	//
	// The failover could have already started and the system could have two
	// virt-launcher pods already: one on failed node stuck in terminating
	// and a second on a new node stuck in Scheduling because volumes are
	// still attached to the old node.
	//
	// For now we only want references to the old copies so they can be deleted
	failedNodevLPodName := ""
	failedNodeVmiName := ""
	var terminatingVlPod *corev1.Pod
	vlPodList, err := GetVirtLauncherPods(log, appDomainName)
	if err != nil {
		log.Errorf("DetachOldWorkload: can't list virt-launcher pods err:%v", err)
		return
	}
	for _, pod := range vlPodList.Items {
		if pod.Spec.NodeName != failedNodeName {
			continue
		}
		val, lblExists := pod.ObjectMeta.Labels[KubevirtVMINameLbl]
		if lblExists {
			failedNodeVmiName = val
		}
		failedNodevLPodName = pod.ObjectMeta.Name
		log.Noticef("DetachOldWorkload found pod:%s vmi:%s on failedNode:%s", failedNodevLPodName, failedNodeVmiName, failedNodeName)
		terminatingVlPod = &pod
		break
	}

	// 2. Make sure the node is unreachable
	nodeCtx, nodeCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer nodeCancel()
	node, err := clientset.CoreV1().Nodes().Get(nodeCtx, failedNodeName, metav1.GetOptions{})
	if (err != nil) || (node == nil) {
		log.Errorf("DetachOldWorkload: can't get node:%s object err:%v", failedNodeName, err)
		return
	}
	if !kubeNodeNotReporting(log, node) {
		log.Warnf("DetachOldWorkload: node not unreachable, exiting")
		return
	}

	// 3. Need VMIRs Name to scale replicas.  The VMIRs name is also the anchor which will not change over
	// a failover.
	vmiRsName, err := GetVmiRsName(log, appDomainName)

	// 4. Get all replicas on the failed node which are part of a longhorn volume backing a pvc claimed by the vmi
	// We will need these references to fix volumeattachment and nodeId references.
	// The caller saw a terminating pod; if it is gone now, retry on the next tick.
	if terminatingVlPod == nil {
		log.Errorf("Cluster failover of appDomainName:%s cannot continue: no virt-launcher pod on failedNode:%s",
			appDomainName, failedNodeName)
		return
	}
	lhVolNames, err := getPodsLhVols(terminatingVlPod, wdFunc)
	if err != nil {
		log.Errorf("Cluster failover of appDomainName:%s cannot continue: %v", appDomainName, err)
		return
	}
	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		log.Errorf("Cluster failover of appDomainName:%s cannot continue: can't get longhorn client: %v", appDomainName, err)
		return
	}
	lhReplicas := lhClient.LonghornV1beta2().Replicas(longhornNamespace)
	lhVols := lhClient.LonghornV1beta2().Volumes(longhornNamespace)

	// This is the point of no return, every volume must keep a replica which is safe
	// to run on once the failed node's replicas are deleted.
	storageDecision := evalFailoverStorage(log, lhVolNames, failedNodeName, lhReplicas, lhVols, wdFunc)
	if !storageDecision.proceed {
		log.Errorf("Cluster failover of appDomainName:%s cannot continue: %s", appDomainName, storageDecision.reason)
		return
	}

	var replicaNames []string
	for _, v := range storageDecision.vols {
		replicaNames = append(replicaNames, v.failedNodeReplicas...)
	}

	// Log all actions before taking them
	for _, v := range storageDecision.vols {
		if v.desired == 0 {
			log.Warnf("DetachOldWorkload redundancy reduced app:%s vol:%s failedNode:%s replicasRemaining:%d desired:unknown",
				appDomainName, v.name, failedNodeName, v.survivors)
			continue
		}
		if v.survivors >= v.desired {
			continue
		}
		noRedundancy := ""
		if v.survivors == 1 {
			noRedundancy = " noRedundancyUntilRebuild:true"
		}
		log.Warnf("DetachOldWorkload redundancy reduced app:%s vol:%s failedNode:%s replicasRemaining:%d desired:%d%s",
			appDomainName, v.name, failedNodeName, v.survivors, v.desired, noRedundancy)
	}
	detachLogRecipe := "DetachOldWorkload Cluster Detach volume from VM pod:%s vmi:%s failedNode:%s replicas:%s"
	log.Noticef(detachLogRecipe, failedNodevLPodName, failedNodeVmiName, failedNodeName, strings.Join(replicaNames, ","))

	// Start Cleanup
	DeleteControlPlanePodsOnNode(log, failedNodeName, wdFunc)

	// Policy for all deletes in the failover path
	gracePeriod := int64(0)
	propagationPolicy := metav1.DeletePropagationForeground

	// Push the kubevirt control plane to schedule new pod, otherwise this can be a larger delay
	if vmiRsName != "" {
		if err := DetachUtilVmirsReplicaReset(log, vmiRsName, wdFunc); err != nil {
			log.Errorf("DetachOldWorkload vmirs scale reset failed for %s: %v", vmiRsName, err)
		}
	}

	// The steps above can take minutes, check again before any delete.
	// Stopping here leaves the terminating pod, so the next tick retries.
	if recheck := evalFailoverStorage(log, lhVolNames, failedNodeName, lhReplicas, lhVols, wdFunc); !recheck.proceed {
		log.Errorf("Cluster failover of appDomainName:%s cannot continue on recheck: %s", appDomainName, recheck.reason)
		return
	}

	// Delete virt-launcher pod on failed node
	if failedNodevLPodName != "" {
		log.Noticef("DetachOldWorkload Deleting virt-launcher pod:%s", failedNodevLPodName)
		podDelCtx, podDelCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		err = clientset.CoreV1().Pods(EVEKubeNameSpace).Delete(podDelCtx, failedNodevLPodName,
			metav1.DeleteOptions{
				GracePeriodSeconds: &gracePeriod,
				PropagationPolicy:  &propagationPolicy,
			})
		podDelCancel()
		if err != nil {
			log.Errorf("DetachOldWorkload Can't delete terminating virt-launcher pod:%s err:%v", failedNodevLPodName, err)
		}
	}

	// Delete vmi on failed node
	if failedNodeVmiName != "" {
		log.Noticef("DetachOldWorkload Deleting vmi:%s", failedNodeVmiName)
		err := TryFastDeleteVmi(log, kvClientset, failedNodeVmiName)
		if err != nil {
			log.Errorf("DetachOldWorkload couldn't delete the Kubevirt VMI:%s for appDomainName:%s err:%v", failedNodeVmiName, appDomainName, err)
		}
	}

	// Delete replica for PVC on failed node
	for _, replicaName := range replicaNames {
		log.Noticef("DetachOldWorkload Deleting replica:%s", replicaName)
		if err := longhornReplicaDelete(replicaName); err != nil {
			log.Errorf("DetachOldWorkload Can't delete failed replica:%s err:%v", replicaName, err)
		}
		wdFunc()
	}

	newVAReportsAttached := false
	maxVAAttachTries := 10 //about 30sec
	currentVAAttachTry := 0
	//
	// The final phase of application failover is cleanup of Volume Attachments and Volume Owner NodeID
	//	Error handling in this path should be treated with the following policy: log it, retry
	//
	for {
		wdFunc()

		currentVAAttachTry++

		log.Noticef("DetachOldWorkload verifying old VA gone, lh vol node IDs correct, and new VA attached try:%d", currentVAAttachTry)

		//
		// First try to force delete all Volume Attachments
		//
		time.Sleep(time.Second * 1)
		vaList, err := GetVolumeAttachmentFromHost(failedNodeName, lhVolNames, log)
		if err != nil {
			log.Errorf("DetachOldWorkload can't list volumeattachments on node/%s err:%v", failedNodeName, err)
		} else if len(vaList) == 0 {
			log.Noticef("DetachOldWorkload node/%s volumeattachment list empty finally", failedNodeName)
			break
		}
		for _, va := range vaList {
			log.Noticef("DetachOldWorkload Deleting volumeattachment %s on remote node %s", va, failedNodeName)
			err = DeleteVolumeAttachment(va, log)
			wdFunc()
			if err != nil {
				log.Errorf("DetachOldWorkload Error deleting volumeattachment %s from PV %v", va, err)
				continue
			}
		}

		// Wait a moment for consistency
		time.Sleep(time.Second * 1)

		// Sometimes at this point we get an odd mismatch in the node listed in the:
		// - virt-launcher pod
		// - volumeattachment
		// - lh vol spec.nodeID
		// - lh vol engine spec.nodeID

		// Find the new nodeID
		newNodeName := ""
		vlPods, err := GetVirtLauncherPods(log, appDomainName)
		if err != nil {
			log.Errorf("DetachOldWorkload: can't list virt-launcher pods err:%v", err)
			return
		}
		for _, vlPod := range vlPods.Items {
			if vlPod.Spec.NodeName == failedNodeName {
				continue
			}

			// Found newly scheduled virt-launcher pod
			newNodeName = vlPod.Spec.NodeName

			// Get new ref to all its vols
			newPodLhVols, err := getPodsLhVols(&vlPod, wdFunc)
			if err != nil {
				log.Errorf("DetachOldWorkload: keeping previous volume list err:%v", err)
				continue
			}
			lhVolNames = newPodLhVols
		}

		// Force set new scheduled node id to allow the volume to start on the new node
		for _, lhVolName := range lhVolNames {
			err = longhornVolumeSetNode(lhVolName, newNodeName)
			log.Noticef("DetachOldWorkload: set lhVol:%s to node:%s err:%v", lhVolName, newNodeName, err)
			wdFunc()

			attached, err := GetVolumeAttachmentAttached(lhVolName, newNodeName, log)
			log.Noticef("DetachOldWorkload: check attachment lhVol:%s node:%s attached:%v err:%v", lhVolName, newNodeName, attached, err)
			wdFunc()
			newVAReportsAttached = attached
		}

		if newVAReportsAttached {
			// New Failed-over-app should start shortly
			break
		}
		if currentVAAttachTry > maxVAAttachTries {
			//
			break
		}
	}
	log.Noticef("DetachOldWorkload Completed failover for appDomainName:%s vmiRs: pod:%s duration:%v", appDomainName, vmiRsName, time.Since(detachStart))
	return
}

// IsClusterMode : Returns true if this node is part of a cluster by checking EdgeNodeClusterConfig.Valid
// We assume that caller has called WaitForKubernetes() thus the EdgeNodeClusterConfig has been filled in and we only need to extract it from pubsub.
func IsClusterMode(ps *pubsub.PubSub, log *base.LogObject, agentName string) bool {
	var encc types.EdgeNodeClusterConfig
	// EdgeNodeClusterConfig subscription
	subEdgeNodeClusterConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.EdgeNodeClusterConfig{},
		Ctx:           &encc,
		CreateHandler: handleEdgeNodeClusterConfigCreate,
		ModifyHandler: handleEdgeNodeClusterConfigModify,
		WarningTime:   15 * time.Second,
		ErrorTime:     30 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	subEdgeNodeClusterConfig.Activate()

	// Wait for zedagent to provide a (possibly empty) EdgeNodeClusterConfig
	for !encc.Initialized {
		log.Noticef("Waiting for EdgeNodeClusterConfig")
		select {
		case change := <-subEdgeNodeClusterConfig.MsgChan():
			subEdgeNodeClusterConfig.ProcessChange(change)
		}
	}
	log.Noticef("IsClusterMode returns %t", encc.Valid)
	return encc.Valid
}

func handleEdgeNodeClusterConfigCreate(ctxArg interface{}, key string,
	configArg interface{}) {
	handleEdgeNodeClusterConfigImpl(ctxArg, key, configArg, nil)
}

func handleEdgeNodeClusterConfigModify(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {
	handleEdgeNodeClusterConfigImpl(ctxArg, key, configArg, oldConfigArg)
}

func handleEdgeNodeClusterConfigImpl(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {

	config := configArg.(types.EdgeNodeClusterConfig)
	encc := ctxArg.(*types.EdgeNodeClusterConfig)
	*encc = config
}

// GetSupportedReplicaCountForCluster : returns the max replica count a cluster can support.
func GetSupportedReplicaCountForCluster(isTwoNodeHACluster bool) (int, error) {
	if isTwoNodeHACluster {
		return DefaultTieBreakerReplicaCount, nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return DefaultLonghornScFullReplicaCount, err
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return DefaultLonghornScFullReplicaCount, err
	}

	nodes, err := clientset.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{
		LabelSelector: TieBreakerNodeLbl + "=" + TieBreakerNodeSet,
	})
	if (err != nil) || (len(nodes.Items) == 0) {
		return DefaultLonghornScFullReplicaCount, err
	}
	// Tie breaker Node exists, limit replicas
	return DefaultTieBreakerReplicaCount, nil
}

// GetStorageClassForReplicaCount : returns the storage class associated with the replica count
func GetStorageClassForReplicaCount(count int) string {
	if count == DefaultLonghornScFullReplicaCount {
		return VolumeCSIClusterStorageClass
	}
	return fmt.Sprintf("%s%d", VolumeCSIStorageClassReplicaPrefix, count)
}

// apiServerProbeTimeout bounds the liveness probe. Short on purpose: it
// exists to decide whether to attempt work, so waiting on it defeats it.
const apiServerProbeTimeout = 3 * time.Second

// APIServerReachable reports whether the local kube-apiserver can serve.
//
// Probes /readyz rather than dialling the port: an apiserver that has lost
// its datastore may still accept connections while answering nothing, and
// callers want to know whether work will succeed, not whether a socket is
// open.
func APIServerReachable() bool {
	client, err := GetClientSet()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiServerProbeTimeout)
	defer cancel()
	res := client.Discovery().RESTClient().Get().AbsPath("/readyz").Do(ctx)
	return res.Error() == nil
}
