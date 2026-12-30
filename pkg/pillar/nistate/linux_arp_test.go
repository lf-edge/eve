// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package nistate

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"golang.org/x/net/bpf"
)

func TestPCAPScopeFor(t *testing.T) {
	staticVIF := AppVIF{StaticIPConfigured: true}
	dynamicVIF := AppVIF{}
	local := types.NetworkInstanceConfig{Type: types.NetworkInstanceTypeLocal}
	localFlowlog := local
	localFlowlog.EnableFlowlog = true
	sw := types.NetworkInstanceConfig{Type: types.NetworkInstanceTypeSwitch}
	tests := []struct {
		name  string
		ni    types.NetworkInstanceConfig
		vifs  []AppVIF
		snoop bool
		want  pcapScope
	}{
		{"switch", sw, nil, true, pcapScope{dns: true, arp: true}},
		{"switch, ARP snooping off", sw, nil, false, pcapScope{dns: true}},
		{"local, no VIFs", local, nil, true, pcapScope{}},
		{"local, dynamic IP", local, []AppVIF{dynamicVIF}, true, pcapScope{}},
		{"local, static IP", local, []AppVIF{dynamicVIF, staticVIF}, true,
			pcapScope{arp: true}},
		{"local, static IP, ARP snooping off", local, []AppVIF{staticVIF}, false,
			pcapScope{}},
		{"local, flowlog", localFlowlog, []AppVIF{dynamicVIF}, true,
			pcapScope{dns: true}},
		{"local, flowlog, static IP", localFlowlog, []AppVIF{staticVIF}, true,
			pcapScope{dns: true, arp: true}},
		{"local, flowlog, static IP, ARP snooping off", localFlowlog,
			[]AppVIF{staticVIF}, false, pcapScope{dns: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pcapScopeFor(tt.ni, tt.vifs, tt.snoop)
			if got != tt.want {
				t.Errorf("pcapScopeFor() = %+v, want %+v", got, tt.want)
			}
			if got.required() != (tt.want.dns || tt.want.arp) {
				t.Errorf("required() = %v for %+v", got.required(), got)
			}
		})
	}
}

var (
	testGuestMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	testBridgeMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0xfe}
	testBcastMAC  = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	testZeroMAC   = net.HardwareAddr{0, 0, 0, 0, 0, 0}
	testGuestIP   = net.IP{10, 1, 0, 9}
	testBridgeIP  = net.IP{10, 1, 0, 1}
)

func serialize(t *testing.T, l ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, l...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func arpFrame(t *testing.T, op uint16, srcMAC net.HardwareAddr, srcIP net.IP,
	dstMAC net.HardwareAddr, dstIP net.IP) []byte {
	ethDst := dstMAC
	if op == layers.ARPRequest {
		ethDst = testBcastMAC
	}
	return serialize(t,
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: ethDst,
			EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet,
			Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: op, SourceHwAddress: srcMAC, SourceProtAddress: srcIP.To4(),
			DstHwAddress: dstMAC, DstProtAddress: dstIP.To4()})
}

func ipv4Frame(t *testing.T, proto layers.IPProtocol, srcPort, dstPort uint16) []byte {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto,
		SrcIP: testGuestIP, DstIP: testBridgeIP}
	eth := &layers.Ethernet{SrcMAC: testGuestMAC, DstMAC: testBridgeMAC,
		EthernetType: layers.EthernetTypeIPv4}
	if proto == layers.IPProtocolTCP {
		tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort)}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		return serialize(t, eth, ip, tcp)
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	return serialize(t, eth, ip, udp, gopacket.Payload([]byte("payload")))
}

func ipv6UDPFrame(t *testing.T, srcPort, dstPort uint16) []byte {
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("fd00::9"), DstIP: net.ParseIP("fd00::1")}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	return serialize(t,
		&layers.Ethernet{SrcMAC: testGuestMAC, DstMAC: testBridgeMAC,
			EthernetType: layers.EthernetTypeIPv6},
		ip, udp, gopacket.Payload([]byte("payload")))
}

// The raw BPF programs are copied from tcpdump -dd output. Run them against sample
// frames to check what they accept.
func TestARPCaptureFilters(t *testing.T) {
	arp := arpFrame(t, layers.ARPRequest, testGuestMAC, testGuestIP,
		testZeroMAC, testBridgeIP)
	dnsQuery := ipv4Frame(t, layers.IPProtocolUDP, 40000, 53)
	dnsReply := ipv4Frame(t, layers.IPProtocolUDP, 53, 40000)
	otherUDP := ipv4Frame(t, layers.IPProtocolUDP, 40000, 8080)
	tcp53 := ipv4Frame(t, layers.IPProtocolTCP, 40000, 53)
	dns6 := ipv6UDPFrame(t, 40000, 53)
	other6 := ipv6UDPFrame(t, 40000, 8080)
	tests := []struct {
		name         string
		program      []bpf.RawInstruction
		frame        []byte
		wantAccepted bool
	}{
		{"arp: ARP", arpInstructions, arp, true},
		{"arp: DNS query", arpInstructions, dnsQuery, false},
		{"arp: TCP", arpInstructions, tcp53, false},
		{"dns+arp: ARP", dnsAndARPInstructions, arp, true},
		{"dns+arp: DNS query", dnsAndARPInstructions, dnsQuery, true},
		{"dns+arp: DNS reply", dnsAndARPInstructions, dnsReply, true},
		{"dns+arp: IPv6 DNS", dnsAndARPInstructions, dns6, true},
		{"dns+arp: other UDP", dnsAndARPInstructions, otherUDP, false},
		{"dns+arp: other IPv6 UDP", dnsAndARPInstructions, other6, false},
		{"dns+arp: TCP port 53", dnsAndARPInstructions, tcp53, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insns, ok := bpf.Disassemble(tt.program)
			if !ok {
				t.Fatal("failed to disassemble the program")
			}
			vm, err := bpf.NewVM(insns)
			if err != nil {
				t.Fatal(err)
			}
			n, err := vm.Run(tt.frame)
			if err != nil {
				t.Fatal(err)
			}
			if accepted := n > 0; accepted != tt.wantAccepted {
				t.Errorf("accepted = %v, want %v", accepted, tt.wantAccepted)
			}
		})
	}
}

func newARPTestNI(niType types.NetworkInstanceType, scope pcapScope) (
	*LinuxCollector, *niInfo, NIBridge) {
	lc := newTestCollector()
	lc.arpSnoopExpiry = time.Minute
	niID := uuid.Must(uuid.NewV4())
	br := NIBridge{NI: niID, BrNum: 1, BrIfName: "bn1"}
	ni := &niInfo{
		config: types.NetworkInstanceConfig{Type: niType},
		bridge: br,
		pcap:   scope,
		vifs: []*vifInfo{{AppVIF: AppVIF{
			NI: niID, App: uuid.Must(uuid.NewV4()), HostIfName: "nbu1x1",
			GuestIfMAC: testGuestMAC, StaticIPConfigured: true}}},
	}
	lc.nis[niID] = ni
	return lc, ni, br
}

func process(t *testing.T, lc *LinuxCollector, br NIBridge, frame []byte) []VIFAddrsUpdate {
	t.Helper()
	packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	return lc.processCapturedPacket(capturedPacket{bridge: br, packet: packet})
}

func TestARPLearnedInLocalNI(t *testing.T) {
	lc, ni, br := newARPTestNI(types.NetworkInstanceTypeLocal, pcapScope{arp: true})

	// Guest announces an address it set without DHCP.
	updates := process(t, lc, br, arpFrame(t, layers.ARPRequest, testGuestMAC,
		testGuestIP, testZeroMAC, testBridgeIP))
	if len(updates) != 1 || len(updates[0].New.IPv4Addrs) != 1 ||
		!updates[0].New.IPv4Addrs[0].Address.Equal(testGuestIP) ||
		updates[0].New.IPv4Addrs[0].AssignedBy != types.AddressSourceStatic {
		t.Fatalf("unexpected updates: %+v", updates)
	}
	// Repeating the same ARP does not report a change.
	updates = process(t, lc, br, arpFrame(t, layers.ARPRequest, testGuestMAC,
		testGuestIP, testZeroMAC, testBridgeIP))
	if len(updates) != 0 {
		t.Fatalf("unexpected updates for a known address: %+v", updates)
	}
	// Reply to the guest names its address in the target fields.
	other := net.IP{10, 1, 0, 10}
	updates = process(t, lc, br, arpFrame(t, layers.ARPReply, testBridgeMAC,
		testBridgeIP, testGuestMAC, other))
	if len(updates) != 1 || len(updates[0].New.IPv4Addrs) != 2 {
		t.Fatalf("unexpected updates: %+v", updates)
	}
	if got := len(ni.vifs[0].ipv4Addrs); got != 2 {
		t.Fatalf("VIF has %d IPv4 addresses, want 2", got)
	}
}

func TestARPProbeIgnored(t *testing.T) {
	lc, ni, br := newARPTestNI(types.NetworkInstanceTypeLocal, pcapScope{arp: true})
	updates := process(t, lc, br, arpFrame(t, layers.ARPRequest, testGuestMAC,
		net.IPv4zero, testZeroMAC, testGuestIP))
	if len(updates) != 0 || len(ni.vifs[0].ipv4Addrs) != 0 {
		t.Fatalf("ARP probe recorded an address: %+v", ni.vifs[0].ipv4Addrs)
	}
}

func TestARPFromUnknownMACIgnored(t *testing.T) {
	lc, ni, br := newARPTestNI(types.NetworkInstanceTypeLocal, pcapScope{arp: true})
	stranger := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x77}
	updates := process(t, lc, br, arpFrame(t, layers.ARPRequest, stranger,
		testGuestIP, testZeroMAC, testBridgeIP))
	if len(updates) != 0 || len(ni.vifs[0].ipv4Addrs) != 0 {
		t.Fatalf("ARP from an unknown MAC recorded an address")
	}
}

func TestARPIgnoredWithoutARPCapture(t *testing.T) {
	lc, ni, br := newARPTestNI(types.NetworkInstanceTypeLocal, pcapScope{dns: true})
	updates := process(t, lc, br, arpFrame(t, layers.ARPRequest, testGuestMAC,
		testGuestIP, testZeroMAC, testBridgeIP))
	if len(updates) != 0 || len(ni.vifs[0].ipv4Addrs) != 0 {
		t.Fatalf("ARP recorded although not captured for the NI")
	}
}
