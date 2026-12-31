// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"
	uuid "github.com/satori/go.uuid"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

// allowAnySrcAddrKey is the network.app.allow.any.source.address property, spelled
// out because the pillar version pinned by evetest predates it.
const allowAnySrcAddrKey pillartypes.GlobalSettingKey = "network.app.allow.any.source.address"

// metadataCallerScript prints the app UUID which the metadata server associates with
// the given source address, as "CALLER:<uuid>" ("CALLER:" if the request failed).
func metadataCallerScript(srcIP string) string {
	return fmt.Sprintf(`out=$(curl -s -m 5 --interface %s http://169.254.169.254/eve/v1/hostname)
echo "CALLER:$out"`, srcIP)
}

// spoofCallerScript adds victimIP as a secondary address and, while asking the
// metadata server who is calling from victimIP, keeps announcing it with gratuitous
// ARP so that replies reach the attacker rather than the victim. The test image has
// neither arping nor python, so the announcements are sent from perl.
func spoofCallerScript(victimIP string) string {
	return fmt.Sprintf(`dev=$(ip -4 route show default | awk '{print $5; exit}')
ip addr add %[1]s/32 dev "$dev"
cat >/tmp/garp.pl <<'EOF'
use strict;
my ($dev, $ip) = @ARGV;
open(my $f, "<", "/sys/class/net/$dev/address") or die "address: $!";
chomp(my $m = <$f>);
$m =~ tr/://d;
my $mac = pack("H12", $m);
open($f, "<", "/sys/class/net/$dev/ifindex") or die "ifindex: $!";
my $ifindex = <$f> + 0;
my $ipn = pack("C4", split(/\./, $ip));
socket(my $s, 17, 3, 0) or die "socket: $!";
my $sll = pack("S n i S C C a8", 17, 0x0806, $ifindex, 0, 0, 6, $mac);
for (1 .. 30) {
	for my $op (1, 2) {
		my $arp = pack("n n C C n", 1, 0x0800, 6, 4, $op) . $mac . $ipn .
			($op == 1 ? "\0" x 6 : $mac) . $ipn;
		send($s, ("\xff" x 6) . $mac . pack("n", 0x0806) . $arp, 0, $sll)
			or die "send: $!";
	}
	select(undef, undef, undef, 0.3);
}
EOF
perl /tmp/garp.pl "$dev" %[1]s 2>&1 &
garp=$!
sleep 1
kill -0 $garp 2>/dev/null || echo "GARP failed"
out=$(curl -sS -m 5 --interface %[1]s http://169.254.169.254/eve/v1/hostname 2>&1)
echo "CALLER:$out"
kill $garp 2>/dev/null
wait $garp 2>/dev/null
ip addr del %[1]s/32 dev "$dev"`, victimIP)
}

// udpListenScript starts a background listener which logs the source address of
// every UDP datagram received on port 9999 during the next two minutes.
const udpListenScript = `cat >/tmp/rx.pl <<'EOF'
use strict;
use Socket;
$| = 1;
socket(my $s, PF_INET, SOCK_DGRAM, 17) or die "socket: $!";
bind($s, sockaddr_in(9999, INADDR_ANY)) or die "bind: $!";
alarm 120;
while (1) {
	my $peer = recv($s, my $buf, 100, 0);
	print "FROM:", inet_ntoa((sockaddr_in($peer))[1]), "\n";
}
EOF
kill "$(cat /tmp/rx.pid 2>/dev/null)" 2>/dev/null
sleep 1
nohup perl /tmp/rx.pl >/tmp/rx.log 2>&1 </dev/null &
echo $! >/tmp/rx.pid
sleep 1`

// rawUDPScript sends UDP datagrams with each of the source addresses to dstIP at
// dstMAC. It writes whole frames, so no address has to be added to the interface
// and no ARP is involved.
func rawUDPScript(dstMAC, dstIP string, srcIPs ...string) string {
	return fmt.Sprintf(`dev=$(ip -4 route show default | awk '{print $5; exit}')
cat >/tmp/tx.pl <<'EOF'
use strict;
my ($dev, $dmac, $dst, @srcs) = @ARGV;
open(my $f, "<", "/sys/class/net/$dev/address") or die "address: $!";
chomp(my $m = <$f>);
$m =~ tr/://d;
$dmac =~ tr/://d;
open($f, "<", "/sys/class/net/$dev/ifindex") or die "ifindex: $!";
my $ifindex = <$f> + 0;
socket(my $s, 17, 3, 0) or die "socket: $!";
my $sll = pack("S n i S C C a8", 17, 0x0800, $ifindex, 0, 0, 6, pack("H12", $dmac));
for (1 .. 5) {
	for my $src (@srcs) {
		my $udp = pack("n n n n", 9999, 9999, 9, 0) . "x";
		my @ip = (0x4500, 20 + length($udp), 0, 0, 0x4011, 0,
			unpack("n4", pack("C8", split(/\./, "$src.$dst"))));
		my $sum = 0;
		$sum += $_ for @ip;
		$sum = ($sum & 0xffff) + ($sum >> 16) while $sum >> 16;
		$ip[5] = ~$sum & 0xffff;
		send($s, pack("H12 H12 n n10", $dmac, $m, 0x0800, @ip) . $udp, 0, $sll)
			or die "send: $!";
	}
	select(undef, undef, undef, 0.2);
}
EOF
perl /tmp/tx.pl "$dev" %s %s %s && echo SENT
sleep 1`, dstMAC, dstIP, strings.Join(srcIPs, " "))
}

// TestAppSourceAddrFilter checks that an application cannot impersonate another
// application on the same Local NI: after taking over the other application's IP
// address with gratuitous ARP, its requests to the metadata server must not be
// attributed to the other application, and the other application must keep its
// connectivity. IP packets using the bridge IP as source must not reach the other
// application either, while those from an unassigned address must. As a positive
// control, both attacks must succeed once source address and ARP filtering are disabled with network.app.allow.any.source.address.
func TestAppSourceAddrFilter(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()

	devName := "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		})
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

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

	niUUID := devConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName: "local-ni",
		Port:        "ethernet0",
		Subnet:      evetest.IPSubnet("10.11.12.0/24"),
		DHCPRange: pillartypes.IPRange{
			Start: evetest.IPAddress("10.11.12.2"),
			End:   evetest.IPAddress("10.11.12.254"),
		},
		Gateway: evetest.IPAddress("10.11.12.1"),
		MTU:     1500,
	})
	addApp := func(name, mac string, sshPort uint16) uuid.UUID {
		return devConfig.AddApplication(evetest.ApplicationInstanceConfig{
			DisplayName: name,
			Activate:    true,
			Image: evetest.DockerContainer{
				ImageName: "lfedge/evetest-ubuntu-ctr",
				Tag:       "1.0",
			},
			VirtualizationMode: eveconfig.VmMode_HVM,
			CPUs:               1,
			MemoryBytes:        500 * evetest.MiB,
			NetworkAdapters: []evetest.AppNetworkAdapter{
				evetest.VirtualNetworkAdapter{
					LogicalLabel:        "vif0",
					NetworkInstanceUUID: niUUID,
					MAC:                 evetest.MACAddress(mac),
					PortFwdRules: []evetest.PortFwdRule{
						{
							Protocol:     evetest.NetworkProtocolTCP,
							EdgeNodePort: sshPort,
							AppPort:      22,
						},
					},
					ACLAllowRules: []evetest.ACLAllowRule{
						{
							Protocol:          evetest.NetworkProtocolAny,
							RemoteSubnet:      evetest.IPSubnet("0.0.0.0/0"),
							OmitProtocolMatch: true,
						},
					},
				},
			},
		})
	}
	const victimMAC = "02:16:3e:00:00:01"
	victimUUID := addApp("victim", victimMAC, 2222)
	attackerUUID := addApp("attacker", "02:16:3e:00:00:02", 2223)
	victimUpdates, stopVictimWatch := device.WatchAppInfo(victimUUID)
	defer stopVictimWatch()
	attackerUpdates, stopAttackerWatch := device.WatchAppInfo(attackerUUID)
	defer stopAttackerWatch()
	device.ApplyConfig(devConfig, false, false)

	timeout := 3 * time.Minute
	device.WaitUntilAppIsRunning(victimUUID, 5*time.Minute)
	device.WaitUntilAppIsRunning(attackerUUID, 5*time.Minute)
	waitForAppIP := func(updates <-chan *eveinfo.ZInfoApp) string {
		var appIP string
		t.Eventually(updates, timeout).Should(Receive(matchers.SatisfyPredicate(
			"App receives IP address",
			func(info *eveinfo.ZInfoApp) bool {
				if len(info.Network) != 1 || len(info.Network[0].IPAddrs) != 1 {
					return false
				}
				appIP = info.Network[0].IPAddrs[0]
				return true
			}).StopIf(appHasError)))
		return appIP
	}
	victimIP := waitForAppIP(victimUpdates)
	attackerIP := waitForAppIP(attackerUpdates)
	evetest.Checkpoint("apps-running")

	appAuth := evetest.UsernamePasswordAuth{
		Username: "root",
		Password: "testpassword",
	}
	sshTimeout := 30 * time.Second
	polling := 5 * time.Second
	log := evetest.Logger()
	runInApp := func(g Gomega, appUUID uuid.UUID, script string) string {
		stdout, stderr, err := device.RunShellScriptInsideApp(
			appUUID, appAuth, script, sshTimeout, 0)
		g.Expect(err).ToNot(HaveOccurred(), "stderr: %s", stderr)
		return stdout
	}
	caller := func(output string) string {
		for _, line := range strings.Split(output, "\n") {
			if after, found := strings.CutPrefix(line, "CALLER:"); found {
				return strings.TrimSpace(after)
			}
		}
		return "<no CALLER line>"
	}

	// Both applications are identified correctly from their own addresses.
	for _, app := range []struct {
		uuid uuid.UUID
		ip   string
	}{{victimUUID, victimIP}, {attackerUUID, attackerIP}} {
		t.Eventually(func(g Gomega) {
			g.Expect(caller(runInApp(g, app.uuid, metadataCallerScript(app.ip)))).To(
				Equal(app.uuid.String()))
		}, timeout, polling).Should(Succeed())
	}

	// The attacker takes over the victim's address; the metadata server must not
	// see the attacker as the victim, and the victim must not lose connectivity.
	log.Infof("Attacker (%s) claims the victim's address %s", attackerIP, victimIP)
	output := runInApp(t, attackerUUID, spoofCallerScript(victimIP))
	log.Infof("Spoof attempt output: %s", output)
	t.Expect(caller(output)).ToNot(Equal(victimUUID.String()))
	t.Expect(caller(runInApp(t, victimUUID, metadataCallerScript(victimIP)))).To(
		Equal(victimUUID.String()))
	evetest.Checkpoint("spoof-blocked")

	// Packets with the bridge IP as source are dropped also between applications,
	// where they need no ARP and, with allow-all ACLs, do not traverse iptables.
	const bridgeIP, unusedIP = "10.11.12.1", "10.11.12.200"
	sendSpoofed := func(g Gomega) string {
		runInApp(g, victimUUID, udpListenScript)
		g.Expect(runInApp(g, attackerUUID, rawUDPScript(victimMAC, victimIP,
			bridgeIP, unusedIP))).To(ContainSubstring("SENT"))
		return runInApp(g, victimUUID, "cat /tmp/rx.log")
	}
	// With Kubernetes networking, bridged traffic always traverses iptables.
	if hypervisor != evetest.HypervisorKubevirt {
		stdout, _, err := device.RunShellScript(
			"cat /proc/sys/net/bridge/bridge-nf-call-iptables", sshTimeout, 0)
		t.Expect(err).ToNot(HaveOccurred())
		t.Expect(strings.TrimSpace(stdout)).To(Equal("0"),
			"bridged traffic must bypass iptables for this check to cover that case")
	}
	received := sendSpoofed(t)
	log.Infof("Victim received with filtering enabled:\n%s", received)
	t.Expect(received).To(ContainSubstring("FROM:" + unusedIP))
	t.Expect(received).ToNot(ContainSubstring("FROM:" + bridgeIP + "\n"))

	// Positive control: with filtering disabled, the same attack succeeds.
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueBool(allowAnySrcAddrKey, true)
	devConfig.SetConfigProperties(cfgProps)
	device.ApplyConfig(devConfig, true, true)
	t.Eventually(func(g Gomega) {
		output := runInApp(g, attackerUUID, spoofCallerScript(victimIP))
		log.Infof("Spoof attempt output with filtering disabled: %s", output)
		g.Expect(caller(output)).To(Equal(victimUUID.String()))
	}, timeout, polling).Should(Succeed())
	t.Eventually(func(g Gomega) {
		g.Expect(sendSpoofed(g)).To(ContainSubstring("FROM:" + bridgeIP + "\n"))
	}, timeout, polling).Should(Succeed())
	evetest.Checkpoint("spoof-succeeds-unfiltered")
}
