// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

// TestLocalNIStaticIPWithoutDHCP checks what is reported for an application with
// a static IP on a Local network instance when the guest sets its address itself
// and holds no DHCP lease. EVE learns the address from the guest's ARP traffic.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP, with Internet access for the app image.
//
// Device configuration
// --------------------
//   - Local NI "local-ni" 10.1.0.0/24, DHCP range .100-.200.
//   - Alpine cloud VM with static IP 10.1.0.20 in its config.
//
// Phases
// ------
//  1. The VM boots with DHCP and leases 10.1.0.20: it is reported with that
//     address and /eve/v1/hostname returns its UUID.
//  2. The VM switches eth0 to a static 10.1.0.20 and the device reboots, so
//     the VM runs without DHCP and EVE has no lease for it. A reboot is needed
//     because EVE keeps a lease it saw for about 65 min after it is released,
//     and an app deactivate/activate does not drop it.
//  3. It is reported as up with 10.1.0.20, with no address mismatch, and
//     /eve/v1/hostname still returns its UUID.
//  4. The VM switches eth0 to 10.1.0.21 instead of the configured address and
//     the device reboots. The VM is reported as up with 10.1.0.21 and an
//     address mismatch.
func TestLocalNIStaticIPWithoutDHCP(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(evetest.HypervisorParameter())
	hypervisor := evetest.GetHypervisorParameterValue()

	devName := "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{NetworkModel: netmodels.SingleEthWithDHCP},
		evetest.RequireInternetConnectivity{},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	image, known := alpineCloudImages[device.GetArch()]
	if !known {
		test.Skipf("no pinned Alpine cloud image for %s", device.GetArch())
	}

	devConfig := evetest.NewEdgeDeviceConfig(devName)
	dhcpNet := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
		NetworkType: evecommon.NetworkType_V4Only,
	})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   dhcpNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	device.ApplyConfig(devConfig, true, true)
	if hypervisor == evetest.HypervisorKubevirt {
		device.WaitForClusterNodeIsReady(20 * time.Minute)
	}

	const (
		staticIP    = "10.1.0.20"
		otherIP     = "10.1.0.21"
		gatewayIP   = "10.1.0.1"
		appMAC      = "5e:91:cb:6a:a5:20"
		appPassword = "static-ip-test"
	)
	niUUID := devConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName: "local-ni",
		Port:        "ethernet0",
		Subnet:      evetest.IPSubnet("10.1.0.0/24"),
		DHCPRange: pillartypes.IPRange{
			Start: evetest.IPAddress("10.1.0.100"),
			End:   evetest.IPAddress("10.1.0.200"),
		},
		Gateway: evetest.IPAddress(gatewayIP),
		MTU:     1500,
	})
	cloudConfig := `#cloud-config
ssh_pwauth: true
chpasswd:
  list: |
    root:` + appPassword + `
  expire: false
write_files:
  - path: /etc/ssh/sshd_config.d/99-allow-root-password.conf
    content: |
      PermitRootLogin yes
runcmd:
  - rc-service sshd restart
`
	appUUID := devConfig.AddApplication(evetest.ApplicationInstanceConfig{
		DisplayName: "static-ip-app",
		Activate:    true,
		Image: evetest.HTTPStorage{
			ImageFormat:       eveconfig.Format_QCOW2,
			ImageSHA256:       image.sha256,
			MaxDownloadBytes:  image.sizeBytes,
			ImageRelativePath: image.relativePath,
			ServerAddress:     "dl-cdn.alpinelinux.org",
			UseHTTPS:          true,
		},
		VirtualizationMode: eveconfig.VmMode_HVM,
		CPUs:               1,
		MemoryBytes:        512 * evetest.MiB,
		UserData:           base64.StdEncoding.EncodeToString([]byte(cloudConfig)),
		NetworkAdapters: []evetest.AppNetworkAdapter{
			evetest.VirtualNetworkAdapter{
				LogicalLabel:        "vif0",
				NetworkInstanceUUID: niUUID,
				MAC:                 evetest.MACAddress(appMAC),
				StaticIP:            evetest.IPAddress(staticIP),
				PortFwdRules: []evetest.PortFwdRule{
					{Protocol: evetest.NetworkProtocolTCP, EdgeNodePort: 2222, AppPort: 22},
				},
				ACLAllowRules: []evetest.ACLAllowRule{
					{
						Protocol:     evetest.NetworkProtocolAny,
						RemoteSubnet: evetest.IPSubnet("0.0.0.0/0"),
					},
				},
			},
		},
	})
	device.ApplyConfig(devConfig, false, false)
	appTimeout := 15 * time.Minute
	device.WaitUntilAppIsRunning(appUUID, appTimeout)
	evetest.Checkpoint("app-running")

	appAuth := evetest.UsernamePasswordAuth{Username: "root", Password: appPassword}
	sshTimeout := 30 * time.Second
	timeout := 5 * time.Minute
	polling := 5 * time.Second
	inApp := func(g Gomega, script string) string {
		out, stderr, err := device.RunShellScriptInsideApp(appUUID, appAuth, script,
			sshTimeout, 0)
		g.Expect(err).ToNot(HaveOccurred(), "stderr: %s", stderr)
		return strings.TrimSpace(out)
	}
	expectReported := func(phase, ip string, mismatch bool) {
		t.Eventually(func(g Gomega) {
			info := device.GetAppInfo(appUUID)
			g.Expect(info).ToNot(BeNil())
			g.Expect(info.GetNetwork()).To(HaveLen(1))
			nw := info.GetNetwork()[0]
			g.Expect(nw.GetIPAddrs()).To(ContainElement(ip))
			g.Expect(nw.GetIpv4Up()).To(BeTrue())
			g.Expect(nw.GetIpAddrMisMatch()).To(Equal(mismatch))
		}, timeout, polling).Should(Succeed(), "app network report %s", phase)
		// inApp connects through the port map, which forwards to staticIP only.
		if ip != staticIP {
			return
		}
		t.Eventually(func(g Gomega) {
			g.Expect(inApp(g, "ip -4 -o addr show eth0")).To(ContainSubstring(ip + "/24"))
		}, timeout, polling).Should(Succeed(), "guest address %s", phase)
	}
	expectIdentified := func(phase string) {
		t.Eventually(func(g Gomega) {
			g.Expect(inApp(g, "wget -qO- -T 10 http://169.254.169.254/eve/v1/hostname")).
				To(Equal(appUUID.String()))
		}, timeout, polling).Should(Succeed(), "metadata server identifies the app %s", phase)
	}
	leases := func() string {
		out, _, err := device.RunShellScript(
			"cat /run/zedrouter/dnsmasq.leases/* 2>/dev/null", time.Minute, 0)
		t.Expect(err).ToNot(HaveOccurred())
		return out
	}

	expectReported("with a DHCP lease", staticIP, false)
	expectIdentified("with a DHCP lease")
	t.Eventually(leases, timeout, polling).Should(ContainSubstring(appMAC),
		"the app leased its address at boot")
	evetest.Checkpoint("leased")

	rebootWithStaticIP := func(ip string) {
		switchToStatic := fmt.Sprintf(`
cat > /etc/network/interfaces.static <<'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet static
	address %s/24
	gateway %s
EOF
mv /etc/network/interfaces.static /etc/network/interfaces
mkdir -p /etc/cloud/cloud.cfg.d
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-static-ip-test.cfg
sync
`, ip, gatewayIP)
		t.Eventually(func(g Gomega) { inApp(g, switchToStatic) }, timeout, polling).
			Should(Succeed())
		device.RequestReboot(false, true)
		device.WaitUntilAppIsRunning(appUUID, appTimeout)
	}

	rebootWithStaticIP(staticIP)
	evetest.Checkpoint("rebooted-without-dhcp")

	expectReported("without a DHCP lease", staticIP, false)
	expectIdentified("without a DHCP lease")
	t.Expect(leases()).ToNot(ContainSubstring(appMAC),
		"the app ran DHCP after the reboot, so the test did not exercise the no-lease case")
	reportApp(device.GetAppInfo(appUUID))

	rebootWithStaticIP(otherIP)
	evetest.Checkpoint("rebooted-with-other-ip")

	expectReported("with another address than configured", otherIP, true)
	t.Expect(leases()).ToNot(ContainSubstring(appMAC),
		"the app ran DHCP after the reboot, so the test did not exercise the no-lease case")
	reportApp(device.GetAppInfo(appUUID))
}

func reportApp(info *eveinfo.ZInfoApp) {
	for _, nw := range info.GetNetwork() {
		evetest.Logger().Infof("app %s: IPAddrs=%v Ipv4Up=%v IpAddrMisMatch=%v",
			nw.GetDevName(), nw.GetIPAddrs(), nw.GetIpv4Up(), nw.GetIpAddrMisMatch())
	}
}
