// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cluster_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/evetest"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/lf-edge/eve/evetest/netmodels"
	"github.com/lf-edge/eve/pkg/pillar/types"
	// revive:disable:dot-imports
	. "github.com/onsi/gomega"
	"google.golang.org/protobuf/proto"
)

const (
	// kubeSvcFlowLoggingKey is the key of the flow logging test parameter.
	kubeSvcFlowLoggingKey = "FLOW_LOGGING"

	kubeSvcNamespace       = "svc-test"
	kubeSvcNodePort        = 30080
	kubeSvcNodePortBody    = "nodeport-ok"
	kubeSvcIngressHost     = "ingress.test"
	kubeSvcIngressBody     = "ingress-ok"
	kubeSvcFlowLogNIName   = "flowlog-ni"
	kubeSvcNodePortPodName = "np-server"
	kubeSvcIngressPodName  = "ing-server"

	// kubeSvcLBCIDR is the kube-vip address pool, inside the subnet of the
	// device's port but outside the DHCP pool of the network model.
	kubeSvcLBCIDR = "172.20.20.240/29"
	// kubeSvcLBCIDR2 is the pool the test changes to, outside the DHCP pool and
	// disjoint from kubeSvcLBCIDR.
	kubeSvcLBCIDR2  = "172.20.20.224/29"
	kubeLBMovedName = "lb-moved"
	kubeLBMovedPort = 8080
	kubeLBMovedBody = "lb-moved-ok"
	// kubeSvcLBCIDR3 is the pool on the second port (ethernet1) the test moves
	// the load balancer to, outside the DHCP pool of that port.
	kubeSvcLBCIDR3  = "172.20.21.224/29"
	kubeLBIfaceName = "lb-iface"
	kubeLBIfacePort = 8081
	kubeLBIfaceBody = "lb-iface-ok"
	kubeLBHTTPName  = "lb-http"
	kubeLBHTTPSName = "lb-https"
	kubeLBHTTPBody  = "lb-http-ok"
	kubeLBHTTPSBody = "lb-https-ok"

	// A real ingress controller (Traefik), restricted to its own IngressClass so
	// that it leaves the Ingress objects above alone, behind its own
	// LoadBalancer service and with ClusterIP backends.
	kubeICImage     = "docker.io/library/traefik:v3.7.21"
	kubeICName      = "ingress-ctrl"
	kubeICClass     = "ingress-ctrl-class"
	kubeICHTTPName  = "ic-http"
	kubeICHTTPSName = "ic-https"
	kubeICHTTPHost  = "ic-http.test"
	kubeICHTTPSHost = "ic-https.test"
	kubeICHTTPBody  = "ic-http-ok"
	kubeICHTTPSBody = "ic-https-ok"

	kubeSvcHTTPServerPerlSrc = `use IO::Socket::INET;
$s = IO::Socket::INET->new(Listen=>20, LocalPort=>$ARGV[0], ReuseAddr=>1) or die $!;
while ($c = $s->accept) {
  while (defined($l = <$c>) && $l =~ /\S/) {}
  print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n$ARGV[1]\n";
  close $c;
}`
)

// kubeSvcFlowLoggingParameter is the test parameter selecting whether flow
// logging is enabled on the Network Instance of the test.
func kubeSvcFlowLoggingParameter() evetest.TestParameterDefinition {
	return evetest.TestParameterDefinition{
		Key:          kubeSvcFlowLoggingKey,
		DefaultValue: false,
		Description: evetest.TestParameterDescription{
			Summary: "Enable flow logging on the Network Instance. Flow logging " +
				"changes which iptables rules EVE installs for Kubernetes " +
				"service traffic",
			Default: "false",
		},
	}
}

// TestKubeServiceNetworking verifies that traffic from the LAN to Kubernetes
// services published by user workloads reaches the pods, with flow logging
// either enabled or disabled on the Network Instance (parameter FLOW_LOGGING).
//
// EVE installs iptables rules for such traffic from the services that zedkube
// discovers: kube-proxy DNATs NodePort and hostPort traffic, so it is forwarded
// through the device rather than delivered locally and EVE has to let it pass
// through its own rules.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP.
//
// Device configuration
// --------------------
//   - A single-node eve-k cluster. A local Network Instance is configured only
//     to switch flow logging on or off, since that state is derived from the
//     Network Instance configuration.
//
// Workloads
// ---------
//   - A NodePort service backed by a pod that answers HTTP requests.
//   - A pod publishing HTTP on host port 80, with a ClusterIP service and an
//     Ingress object pointing at it. No ingress controller is deployed: the
//     Ingress object is what makes zedkube publish ingress information, and
//     the host port exercises the same forwarded-traffic path an ingress
//     controller would use.
//
// Test parameters
// ---------------
//   - TPM (bool) and Filesystem, both standard cluster-test parameters.
//   - FLOW_LOGGING (bool): flow logging on the Network Instance.
//
// Suite placement
// ---------------
//   - TestNativeKubeSuite, as its first test. It shares device requirements and
//     network model with TestNativeKubeAppNetworking, which runs last.
func TestKubeServiceNetworking(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()
	log := evetest.Logger()

	evetest.DefineTestParameters(
		evetest.TPMParameter(),
		evetest.FilesystemParameter(),
		kubeSvcFlowLoggingParameter(),
	)
	withTPM := evetest.GetTPMParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()
	flowLogging := evetest.GetTestParameter[bool](kubeSvcFlowLoggingKey)

	device, deviceIP, _ := kubeSvcBringUp(t, withTPM, filesystem, flowLogging, false)

	shortTimeout := 30 * time.Second
	podReadyTimeout := 10 * time.Minute

	// Wait for the namespace to be gone: a test that follows on the same device
	// would otherwise deploy into the terminating namespace and lose its objects.
	defer func() {
		_, _, _ = device.RunShellScript(fmt.Sprintf(
			"eve exec kube kubectl delete namespace %s --ignore-not-found --timeout=5m",
			kubeSvcNamespace), 6*time.Minute, 0)
	}()

	log.Infof("Deploying the NodePort and Ingress workloads")
	applyManifest(t, device, kubeSvcManifest(), shortTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeSvcNodePortPodName, podReadyTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeSvcIngressPodName, podReadyTimeout)
	evetest.Checkpoint("services-deployed")

	// zedkube collects services periodically and nim then applies the rules,
	// so allow a few collection intervals.
	reachTimeout := 3 * time.Minute

	log.Infof("Testing NodePort service reachability from the LAN")
	nodePortURL := fmt.Sprintf("http://%s/", net.JoinHostPort(
		deviceIP.String(), fmt.Sprintf("%d", kubeSvcNodePort)))
	t.Eventually(func() string {
		return httpGet(nodePortURL, "")
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeSvcNodePortBody),
		"a NodePort service must be reachable from the LAN via the node address")
	evetest.Checkpoint("nodeport-reachable")

	log.Infof("Testing HTTP ingress reachability from the LAN")
	ingressURL := fmt.Sprintf("http://%s/", deviceIP.String())
	t.Eventually(func() string {
		return httpGet(ingressURL, kubeSvcIngressHost)
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeSvcIngressBody),
		"a workload behind an Ingress must be reachable from the LAN on port 80")
	evetest.Checkpoint("ingress-reachable")
}

// kubeSvcBringUp sets up a single-node eve-k cluster with a local Network
// Instance carrying the requested flow logging state, and returns the device
// and its IPv4 address on ethernet0. With loadBalancer set, the cluster is also
// configured with a kube-vip address pool on ethernet0 (kubeSvcLBCIDR), the
// device gets a second port, ethernet1, to move the load balancer to, and the
// DHCP pools of the network model are restricted to leave the pools free. The
// returned function sets the kube-vip pool and the interface it is announced on.
func kubeSvcBringUp(t *WithT, withTPM bool, filesystem evetest.Filesystem,
	flowLogging, loadBalancer bool) (*evetest.EdgeDevice, net.IP, func(iface, cidr string)) {

	log := evetest.Logger()
	devName := "edge-dev"
	requiredDevice := clusterDeviceRequirements(devName, withTPM, filesystem, false)
	netModel := netmodels.SingleEthWithDHCP
	if loadBalancer {
		// Keep the DHCP pools clear of the load balancer pools: zedkube refuses
		// a pool that contains one of the device's own addresses. Other tests
		// keep the unmodified model, so that they can reuse each other's device.
		netModel = proto.Clone(netmodels.TwoMgmtPorts).(*api.NetworkModel)
		netModel.Networks[0].Ipv4.Dhcp.IpRange = &api.IPRange{
			FromIp: "172.20.20.10", ToIp: "172.20.20.200"}
		netModel.Networks[1].Ipv4.Dhcp.IpRange = &api.IPRange{
			FromIp: "172.20.21.10", ToIp: "172.20.21.200"}
	}
	requiredNetModel := evetest.RequireNetworkModel{NetworkModel: netModel}
	evetest.Setup(requiredDevice, requiredNetModel)
	evetest.Checkpoint("setup-done")

	clusterCfg := evetest.NewEdgeClusterConfig(
		eveconfig.ClusterType_CLUSTER_TYPE_REPLICATED_STORAGE,
		evetest.ClusterNode{
			DevName:          devName,
			ClusterIP:        evetest.IPAddressWithPrefix("10.244.244.2/24"),
			ClusterInterface: "ethernet0",
			BootstrapNode:    true,
		},
	)
	if loadBalancer {
		clusterCfg.SetNativeK8SOrchestration(true)
		clusterCfg.SetLoadBalancer("ethernet0", kubeSvcLBCIDR)
	}
	mgmtNet := clusterCfg.AddNetwork(
		evetest.DHCPNetworkConfig{NetworkType: evecommon.NetworkType_V4Only})
	clusterCfg.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   mgmtNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	if loadBalancer {
		clusterCfg.AddNetworkAdapter(evetest.NetworkAdapterConfig{
			LogicalLabel:  "ethernet1",
			PhysicalLabel: "eth1",
			InterfaceName: "eth1",
			NetworkUUID:   mgmtNet,
			Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
		})
	}
	devConfig := clusterCfg.GetDeviceConfig(devName)

	device := evetest.GetEdgeDevice(devName)
	device.ApplyConfig(devConfig, true, true)
	evetest.Checkpoint("initial-config-applied")

	log.Infof("Waiting for the single-node eve-k cluster to become ready")
	device.WaitForClusterNodeIsReady(20 * time.Minute)
	waitForKubeInitDeployed(t, device, 10*time.Minute)
	evetest.Checkpoint("cluster-is-ready")

	log.Infof("Configuring a Network Instance with flow logging enabled=%t", flowLogging)
	devConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName:   kubeSvcFlowLogNIName,
		Port:          "ethernet0",
		Subnet:        evetest.IPSubnet("10.11.12.0/24"),
		Gateway:       evetest.IPAddress("10.11.12.1"),
		DHCPRange:     types.IPRange{Start: evetest.IPAddress("10.11.12.100"), End: evetest.IPAddress("10.11.12.254")},
		EnableFlowlog: flowLogging,
		MTU:           1500,
		ClusterWide:   true,
	})
	device.ApplyConfig(devConfig, true, true)
	evetest.Checkpoint("network-instance-configured")

	deviceIP := firstIPv4(t, device.GetDeviceIPAddress("ethernet0"), "device ethernet0")
	setLBPool := func(iface, cidr string) {
		clusterCfg.SetLoadBalancer(iface, cidr)
		device.ApplyConfig(devConfig, true, true)
	}
	return device, deviceIP, setLBPool
}

// TestKubeLoadBalancerNetworking verifies that traffic from the LAN to
// Kubernetes LoadBalancer services, and through an ingress controller published
// by one, reaches the pods, with flow logging either enabled or disabled on the
// Network Instance (parameter FLOW_LOGGING).
//
// The controller configures kube-vip with an address pool on the device's
// port; kube-vip-cloud-provider assigns a virtual IP to each LoadBalancer
// service and kube-vip announces it by ARP. EVE builds its iptables rules for
// such traffic from the virtual IP (-d <IP> --dport <port>) instead of from the
// port alone, and for the Ingress objects it adds generic rules for ports 80
// and 443.
//
// Network model
// -------------
//   - netmodels.TwoMgmtPorts, with the DHCP pools restricted to leave
//     kubeSvcLBCIDR and kubeSvcLBCIDR3 free for the load balancer.
//
// Device configuration
// --------------------
//   - A single-node eve-k cluster with native Kubernetes orchestration and a
//     kube-vip address pool (kubeSvcLBCIDR) on ethernet0. ethernet1 is a
//     second port the load balancer is moved to at the end. A local Network
//     Instance is configured only to switch flow logging on or off.
//
// Workloads
// ---------
//   - A pod answering HTTP on port 80 and another on port 443, each behind its
//     own LoadBalancer service. The pod on port 443 speaks plain HTTP: only
//     whether the connection gets through the device's rules matters here.
//   - A Traefik ingress controller behind its own LoadBalancer service, and two
//     pods behind ClusterIP services, published by an Ingress (HTTP) and an
//     Ingress with a TLS entry (HTTPS) of the controller's IngressClass. The
//     controller publishes its own virtual IP in their status and routes by
//     host. For such ClusterIP backends EVE builds generic port 80 and 443
//     rules, in addition to the rules of the controller's LoadBalancer service.
//   - The address pool is changed to another one on the same port and a
//     further LoadBalancer service is created: it must get its address from
//     the new pool and be reachable, while the first service keeps working.
//   - Finally the load balancer is moved to the other port (interface and pool):
//     the kube-vip pods must restart, and a further service must get an
//     address of the new pool that is announced on the new port only.
//
// Test parameters
// ---------------
//   - TPM (bool) and Filesystem, both standard cluster-test parameters.
//   - FLOW_LOGGING (bool): flow logging on the Network Instance.
//
// Suite placement
// ---------------
//   - TestNativeKubeSuite, after the other tests: it needs its own cluster
//     configuration and network model, and pulls the kube-vip images.
func TestKubeLoadBalancerNetworking(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()
	log := evetest.Logger()

	evetest.DefineTestParameters(
		evetest.TPMParameter(),
		evetest.FilesystemParameter(),
		kubeSvcFlowLoggingParameter(),
	)
	withTPM := evetest.GetTPMParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()
	flowLogging := evetest.GetTestParameter[bool](kubeSvcFlowLoggingKey)

	device, deviceIP, setLBPool := kubeSvcBringUp(t, withTPM, filesystem, flowLogging, true)

	shortTimeout := 30 * time.Second
	podReadyTimeout := 10 * time.Minute
	reachTimeout := 3 * time.Minute

	// Wait for the namespace to be gone: a test that follows on the same device
	// would otherwise deploy into the terminating namespace and lose its objects.
	// The cluster-scoped objects of the ingress controller are not part of it.
	defer func() {
		_, _, _ = device.RunShellScript(fmt.Sprintf(
			"eve exec kube kubectl delete clusterrole,clusterrolebinding,ingressclass "+
				"-l app=%s --ignore-not-found; "+
				"eve exec kube kubectl delete namespace %s --ignore-not-found --timeout=5m",
			kubeICName, kubeSvcNamespace), 6*time.Minute, 0)
	}()

	log.Infof("Deploying the LoadBalancer workloads")
	applyManifest(t, device, kubeLBManifest(), shortTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeLBHTTPName, podReadyTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeLBHTTPSName, podReadyTimeout)
	evetest.Checkpoint("services-deployed")

	vips := map[string]net.IP{}
	for _, svc := range []string{kubeLBHTTPName, kubeLBHTTPSName} {
		vips[svc] = waitForServiceVIP(t, device, svc, kubeSvcLBCIDR, deviceIP)
	}
	evetest.Checkpoint("load-balancer-ips-assigned")

	log.Infof("Testing LoadBalancer service reachability from the LAN on port 80")
	httpURL := fmt.Sprintf("http://%s/", vips[kubeLBHTTPName])
	t.Eventually(func() string {
		return httpGet(httpURL, "")
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeLBHTTPBody),
		"a LoadBalancer service must be reachable from the LAN on its virtual IP, "+
			"port 80")
	evetest.Checkpoint("load-balancer-http-reachable")

	log.Infof("Testing LoadBalancer service reachability from the LAN on port 443")
	httpsURL := fmt.Sprintf("http://%s/", net.JoinHostPort(
		vips[kubeLBHTTPSName].String(), "443"))
	t.Eventually(func() string {
		return httpGet(httpsURL, "")
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeLBHTTPSBody),
		"a LoadBalancer service must be reachable from the LAN on its virtual IP, "+
			"port 443")
	evetest.Checkpoint("load-balancer-https-reachable")

	log.Infof("Deploying a real ingress controller behind its own LoadBalancer service")
	applyManifest(t, device, kubeICManifest(), shortTimeout)
	for _, pod := range []string{kubeICName, kubeICHTTPName, kubeICHTTPSName} {
		waitForPodReady(t, device, kubeSvcNamespace, pod, podReadyTimeout)
	}
	evetest.Checkpoint("ingress-controller-deployed")

	icVIP := waitForServiceVIP(t, device, kubeICName, kubeSvcLBCIDR, deviceIP)
	for _, ing := range []string{kubeICHTTPName, kubeICHTTPSName} {
		script := fmt.Sprintf("eve exec kube kubectl get ingress %s -n %s "+
			"-o jsonpath='{.status.loadBalancer.ingress[0].ip}'", ing, kubeSvcNamespace)
		t.Eventually(func() string {
			out, _, err := device.RunShellScript(script, shortTimeout, 0)
			if err != nil {
				return ""
			}
			return strings.TrimSpace(out)
		}, reachTimeout, 5*time.Second).Should(Equal(icVIP.String()),
			"the ingress controller must publish its virtual IP in the status of ingress %s", ing)
	}
	evetest.Checkpoint("ingress-controller-status-published")

	log.Infof("Testing host-based routing of the ingress controller from the LAN")
	icHTTPURL := fmt.Sprintf("http://%s/", icVIP)
	icHTTPSURL := fmt.Sprintf("https://%s/", icVIP)
	t.Eventually(func() string {
		return httpGet(icHTTPURL, kubeICHTTPHost)
	}, reachTimeout, 5*time.Second).Should(Equal(kubeICHTTPBody),
		"an HTTP Ingress must be reachable from the LAN through the ingress "+
			"controller on its virtual IP, port 80")
	t.Eventually(func() string {
		return httpGet(icHTTPSURL, kubeICHTTPSHost)
	}, reachTimeout, 5*time.Second).Should(Equal(kubeICHTTPSBody),
		"an HTTPS Ingress must be reachable from the LAN through the ingress "+
			"controller on its virtual IP, port 443")
	t.Expect(httpGet(icHTTPURL, "unknown.test")).To(Equal("404 page not found"),
		"the ingress controller must answer for a host without an Ingress")
	t.Expect(httpGet(icHTTPSURL, "unknown.test")).To(Equal("404 page not found"),
		"the ingress controller must answer for a host without an Ingress")
	evetest.Checkpoint("ingress-controller-routing-verified")

	log.Infof("Changing the address pool of the load balancer to %s", kubeSvcLBCIDR2)
	setLBPool("ethernet0", kubeSvcLBCIDR2)
	const poolScript = "eve exec kube kubectl get configmap kubevip -n kube-system " +
		"-o jsonpath='{.data.cidr-global}'"
	t.Eventually(func() string {
		out, _, err := device.RunShellScript(poolScript, shortTimeout, 0)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}, 5*time.Minute, 5*time.Second).Should(Equal(kubeSvcLBCIDR2),
		"the new address pool must reach the kube-vip ConfigMap")
	evetest.Checkpoint("load-balancer-pool-changed")

	applyManifest(t, device, kubeLBWorkload(kubeLBMovedName, kubeLBMovedPort,
		kubeLBMovedBody), shortTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeLBMovedName, podReadyTimeout)
	movedVIP := waitForServiceVIP(t, device, kubeLBMovedName, kubeSvcLBCIDR2, deviceIP)
	movedURL := fmt.Sprintf("http://%s:%d/", movedVIP, kubeLBMovedPort)
	t.Eventually(func() string {
		return httpGet(movedURL, "")
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeLBMovedBody),
		"a service created after the pool change must be reachable from the LAN "+
			"on a virtual IP of the new pool")
	t.Expect(httpGet(httpURL, "")).To(ContainSubstring(kubeLBHTTPBody),
		"a service of the previous pool must keep working after the change")
	evetest.Checkpoint("load-balancer-pool-change-verified")

	log.Infof("Moving the load balancer to ethernet1 with the pool %s", kubeSvcLBCIDR3)
	const podsScript = "eve exec kube kubectl get pods -n kube-system " +
		"-l app.kubernetes.io/name=kube-vip-ds -o jsonpath='{.items[*].metadata.uid}'"
	kubeVIPPods := func() string {
		out, _, err := device.RunShellScript(podsScript, shortTimeout, 0)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}
	podsBefore := kubeVIPPods()
	t.Expect(podsBefore).ToNot(BeEmpty(), "kube-vip pods must be running")
	setLBPool("ethernet1", kubeSvcLBCIDR3)
	const ifaceScript = "eve exec kube kubectl get configmap kubevip -n kube-system " +
		"-o jsonpath='{.data.interface-global}'"
	t.Eventually(func() string {
		out, _, err := device.RunShellScript(ifaceScript, shortTimeout, 0)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}, 5*time.Minute, 5*time.Second).Should(Equal("eth1"),
		"the new interface must reach the kube-vip ConfigMap")
	t.Eventually(func() bool {
		pods := kubeVIPPods()
		return pods != "" && pods != podsBefore
	}, 5*time.Minute, 5*time.Second).Should(BeTrue(),
		"the kube-vip pods must be restarted to announce on the new interface")
	_, _, err := device.RunShellScript("eve exec kube kubectl rollout status "+
		"daemonset/kube-vip-ds -n kube-system --timeout=180s", 4*time.Minute, 0)
	t.Expect(err).ToNot(HaveOccurred(), "the kube-vip DaemonSet must roll out")
	evetest.Checkpoint("load-balancer-interface-changed")

	applyManifest(t, device, kubeLBWorkload(kubeLBIfaceName, kubeLBIfacePort,
		kubeLBIfaceBody), shortTimeout)
	waitForPodReady(t, device, kubeSvcNamespace, kubeLBIfaceName, podReadyTimeout)
	ifaceVIP := waitForServiceVIP(t, device, kubeLBIfaceName, kubeSvcLBCIDR3, deviceIP)
	onPort := func(port string) string {
		out, _, err := device.RunShellScript("ip -o -4 addr show dev "+port, shortTimeout, 0)
		if err != nil {
			return ""
		}
		return out
	}
	t.Eventually(func() string { return onPort("eth1") }, 2*time.Minute, 5*time.Second).
		Should(ContainSubstring(ifaceVIP.String()+"/"),
			"the virtual IP must be announced on the new interface")
	t.Expect(onPort("eth0")).ToNot(ContainSubstring(ifaceVIP.String()+"/"),
		"the virtual IP must not be on the old interface")
	ifaceURL := fmt.Sprintf("http://%s:%d/", ifaceVIP, kubeLBIfacePort)
	t.Eventually(func() string {
		return httpGet(ifaceURL, "")
	}, reachTimeout, 5*time.Second).Should(ContainSubstring(kubeLBIfaceBody),
		"a service created after the interface change must be reachable from "+
			"the LAN of the new interface")
	log.Infof("Service of the previous interface answers after the move: %t",
		strings.Contains(httpGet(httpURL, ""), kubeLBHTTPBody))
	evetest.Checkpoint("load-balancer-interface-change-verified")
}

// waitForKubeInitDeployed waits for kube-init to finish deploying the cluster
// components (Longhorn, KubeVirt, CDI, ...). A node is Ready long before that,
// and the deploy takes several minutes longer on a loaded host. Meanwhile the
// device is busy enough for SSH sessions and API calls to stall, so a test
// that starts its own clock after the node is Ready races the deploy.
//
// The wait does not cover what kube-init does right after the deploy: the
// restart of k3s for the transition to the replicated cluster and the apply of
// kube-vip, which follow about a minute later. The waits of the tests for the
// virtual IPs, and the retries of applyManifest, take care of that.
func waitForKubeInitDeployed(t *WithT, device *evetest.EdgeDevice, timeout time.Duration) {
	evetest.Logger().Infof("Waiting for kube-init to deploy the cluster components")
	t.Eventually(func() error {
		_, _, err := device.RunShellScript(
			"eve exec kube test -f /var/lib/all_components_initialized", 30*time.Second, 0)
		return err
	}, timeout, 10*time.Second).Should(Succeed(),
		"kube-init must finish deploying the cluster components")
}

// waitForServiceVIP waits for kube-vip to assign a virtual IP to a
// LoadBalancer service, checks that it comes from the given pool and is not
// the device's own address, and returns it.
func waitForServiceVIP(t *WithT, device *evetest.EdgeDevice, svc, pool string,
	deviceIP net.IP) net.IP {

	evetest.Logger().Infof("Waiting for service %s to get a virtual IP", svc)
	_, lbNet, err := net.ParseCIDR(pool)
	t.Expect(err).ToNot(HaveOccurred())
	script := fmt.Sprintf("eve exec kube kubectl get svc %s -n %s "+
		"-o jsonpath='{.status.loadBalancer.ingress[0].ip}'", svc, kubeSvcNamespace)
	var vip string
	t.Eventually(func() string {
		out, _, err := device.RunShellScript(script, 30*time.Second, 0)
		if err != nil {
			return ""
		}
		vip = strings.TrimSpace(out)
		return vip
	}, 5*time.Minute, 5*time.Second).ShouldNot(BeEmpty(),
		"kube-vip must assign a virtual IP to service %s", svc)
	ip := net.ParseIP(vip)
	t.Expect(ip).ToNot(BeNil(), "virtual IP %q of service %s", vip, svc)
	t.Expect(lbNet.Contains(ip)).To(BeTrue(),
		"virtual IP %s of service %s must come from the pool %s", ip, svc, pool)
	t.Expect(ip.Equal(deviceIP)).To(BeFalse())
	return ip
}

// kubeLBWorkload returns a pod answering HTTP on the given port, behind a
// LoadBalancer service of the same name.
func kubeLBWorkload(name string, port int, body string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %[1]s
  namespace: %[2]s
  labels:
    app: %[1]s
spec:
  containers:
  - name: %[1]s
    image: %[3]s:%[4]s
    command: ["perl", "-e", %[5]q, "%[6]d", "%[7]s"]
    ports:
    - containerPort: %[6]d
---
apiVersion: v1
kind: Service
metadata:
  name: %[1]s
  namespace: %[2]s
spec:
  type: LoadBalancer
  selector:
    app: %[1]s
  ports:
  - port: %[6]d
    targetPort: %[6]d
`, name, kubeSvcNamespace, appImageName, appImageTag,
		kubeSvcHTTPServerPerlSrc, port, body)
}

// kubeLBManifest returns the Kubernetes objects that
// TestKubeLoadBalancerNetworking deploys first.
func kubeLBManifest() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
%s---
%s`, kubeSvcNamespace,
		kubeLBWorkload(kubeLBHTTPName, 80, kubeLBHTTPBody),
		kubeLBWorkload(kubeLBHTTPSName, 443, kubeLBHTTPSBody))
}

// kubeICManifest returns the Kubernetes objects of the real ingress controller
// part of TestKubeLoadBalancerNetworking: a Traefik pod that handles only the
// Ingress objects of its own IngressClass and publishes the address of its
// LoadBalancer service in their status, and two pods behind ClusterIP services
// published through it, over HTTP and over HTTPS.
func kubeICManifest() string {
	backend := func(name, host, body string, tls bool) string {
		annotations := `
    traefik.ingress.kubernetes.io/router.entrypoints: web`
		tlsBlock := ""
		if tls {
			annotations = `
    traefik.ingress.kubernetes.io/router.entrypoints: websecure
    traefik.ingress.kubernetes.io/router.tls: "true"`
			tlsBlock = fmt.Sprintf("\n  tls:\n  - hosts:\n    - %s", host)
		}
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %[1]s
  namespace: %[2]s
  labels:
    app: %[1]s
spec:
  containers:
  - name: %[1]s
    image: %[3]s:%[4]s
    command: ["perl", "-e", %[5]q, "8080", "%[6]s"]
    ports:
    - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: %[1]s
  namespace: %[2]s
spec:
  type: ClusterIP
  selector:
    app: %[1]s
  ports:
  - port: 80
    targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: %[1]s
  namespace: %[2]s
  annotations:%[8]s
spec:
  ingressClassName: %[9]s%[10]s
  rules:
  - host: %[7]s
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: %[1]s
            port:
              number: 80
---
`, name, kubeSvcNamespace, appImageName, appImageTag, kubeSvcHTTPServerPerlSrc,
			body, host, annotations, kubeICClass, tlsBlock)
	}
	controller := fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: %[1]s
  namespace: %[2]s
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %[1]s
  labels:
    app: %[1]s
rules:
- apiGroups: [""]
  resources: ["services", "secrets", "nodes", "namespaces"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["discovery.k8s.io"]
  resources: ["endpointslices"]
  verbs: ["list", "watch"]
- apiGroups: ["extensions", "networking.k8s.io"]
  resources: ["ingresses", "ingressclasses"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["extensions", "networking.k8s.io"]
  resources: ["ingresses/status"]
  verbs: ["update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: %[1]s
  labels:
    app: %[1]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %[1]s
subjects:
- kind: ServiceAccount
  name: %[1]s
  namespace: %[2]s
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: %[3]s
  labels:
    app: %[1]s
spec:
  controller: traefik.io/ingress-controller
---
apiVersion: v1
kind: Pod
metadata:
  name: %[1]s
  namespace: %[2]s
  labels:
    app: %[1]s
spec:
  serviceAccountName: %[1]s
  containers:
  - name: traefik
    image: %[4]s
    args:
    - --entryPoints.web.address=:8000
    - --entryPoints.websecure.address=:8443
    - --providers.kubernetesingress=true
    - --providers.kubernetesingress.ingressclass=%[3]s
    - --providers.kubernetesingress.ingressendpoint.publishedservice=%[2]s/%[1]s
    ports:
    - containerPort: 8000
    - containerPort: 8443
---
apiVersion: v1
kind: Service
metadata:
  name: %[1]s
  namespace: %[2]s
spec:
  type: LoadBalancer
  selector:
    app: %[1]s
  ports:
  - name: web
    port: 80
    targetPort: 8000
  - name: websecure
    port: 443
    targetPort: 8443
---
`, kubeICName, kubeSvcNamespace, kubeICClass, kubeICImage)
	return strings.TrimSuffix(controller+
		backend(kubeICHTTPName, kubeICHTTPHost, kubeICHTTPBody, false)+
		backend(kubeICHTTPSName, kubeICHTTPSHost, kubeICHTTPSBody, true), "---\n")
}

// httpGet returns the body of the response to a GET of url, or an empty string
// on any failure, so callers can poll it inside Eventually. If host is not
// empty it is sent in the Host header. The certificate of an HTTPS server is
// not verified: the servers of the tests use self-signed ones.
func httpGet(url, host string) string {
	client := http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

// kubeSvcManifest returns the Kubernetes objects deployed by the test.
func kubeSvcManifest() string {
	server := func(name string, port int, body string, hostPort int) string {
		hostPortLine := ""
		if hostPort != 0 {
			hostPortLine = fmt.Sprintf("\n      hostPort: %d", hostPort)
		}
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %[1]s
  namespace: %[2]s
  labels:
    app: %[1]s
spec:
  containers:
  - name: %[1]s
    image: %[3]s:%[4]s
    command: ["perl", "-e", %[5]q, "%[6]d", "%[7]s"]
    ports:
    - containerPort: %[6]d%[8]s
`, name, kubeSvcNamespace, appImageName, appImageTag,
			kubeSvcHTTPServerPerlSrc, port, body, hostPortLine)
	}
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
%[2]s---
apiVersion: v1
kind: Service
metadata:
  name: %[3]s
  namespace: %[1]s
spec:
  type: NodePort
  selector:
    app: %[3]s
  ports:
  - port: 8080
    targetPort: 8080
    nodePort: %[4]d
---
%[5]s---
apiVersion: v1
kind: Service
metadata:
  name: %[6]s
  namespace: %[1]s
spec:
  type: ClusterIP
  selector:
    app: %[6]s
  ports:
  - port: 80
    targetPort: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: %[6]s
  namespace: %[1]s
spec:
  rules:
  - host: %[7]s
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: %[6]s
            port:
              number: 80
`, kubeSvcNamespace,
		server(kubeSvcNodePortPodName, 8080, kubeSvcNodePortBody, 0),
		kubeSvcNodePortPodName, kubeSvcNodePort,
		server(kubeSvcIngressPodName, 80, kubeSvcIngressBody, 80),
		kubeSvcIngressPodName, kubeSvcIngressHost)
}
