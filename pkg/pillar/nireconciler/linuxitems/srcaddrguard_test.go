// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package linuxitems

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	"github.com/sirupsen/logrus"
)

// showFilters returns the guard filters of one protocol.
func showFilters(t *testing.T, ifName, protocol, prio string) string {
	out, err := exec.Command("tc", "filter", "show", "dev", ifName, "parent", "ffff:",
		"protocol", protocol, "prio", prio).Output()
	if err != nil {
		t.Fatalf("tc filter show: %v", err)
	}
	return string(out)
}

// Run with CAP_NET_ADMIN, e.g. unshare -rn go test -run TestSrcAddrGuardConfigurator.
func TestSrcAddrGuardConfigurator(t *testing.T) {
	const ifName = "srcguard0"
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc is not installed")
	}
	if err := exec.Command("ip", "link", "add", ifName, "type", "dummy").Run(); err != nil {
		t.Skipf("cannot create a dummy interface (needs CAP_NET_ADMIN): %v", err)
	}
	defer exec.Command("ip", "link", "del", ifName).Run()
	if out, err := exec.Command("tc", "qdisc", "add", "dev", ifName,
		"ingress").CombinedOutput(); err != nil {
		t.Fatalf("tc qdisc add: %s %v", out, err)
	}
	c := &SrcAddrGuardConfigurator{Log: base.NewSourceLogObject(logrus.StandardLogger(), "test", 1)}
	ctx := context.Background()
	netIf := genericitems.NetworkIf{IfName: ifName}
	guard := func(ips ...string) SrcAddrGuard {
		g := SrcAddrGuard{NetIf: netIf}
		for _, ip := range ips {
			g.DeniedIPs = append(g.DeniedIPs, net.ParseIP(ip))
		}
		return g
	}
	// expect checks the IPv4 addresses filtered for IP and ARP, given in hex.
	expect := func(present, absent []string) {
		t.Helper()
		ip := showFilters(t, ifName, "ip", "2")
		arp := showFilters(t, ifName, "arp", "1")
		for _, want := range []bool{true, false} {
			addrs := present
			if !want {
				addrs = absent
			}
			for _, a := range addrs {
				if strings.Contains(ip, "match "+a+"/ffffffff at 12") != want {
					t.Errorf("IP filter for %s present=%t:\n%s", a, !want, ip)
				}
				arpMatch := "match 0000" + a[:4] + "/0000ffff at 12\n" +
					"  match " + a[4:] + "0000/ffff0000 at 16"
				if strings.Contains(arp, arpMatch) != want {
					t.Errorf("ARP filter for %s present=%t:\n%s", a, !want, arp)
				}
			}
		}
	}

	// 10.10.10.1 and 10.10.11.1 share a hash bucket.
	g1 := guard("10.10.10.1", "10.10.11.1", "10.10.10.3")
	if err := c.Create(ctx, g1); err != nil {
		t.Fatal(err)
	}
	expect([]string{"0a0a0a01", "0a0a0b01", "0a0a0a03"}, nil)
	for _, bucket := range []string{"2:1:1 ", "2:1:2 ", "2:3:1 "} {
		if out := showFilters(t, ifName, "ip", "2"); !strings.Contains(out, "fh "+bucket) {
			t.Errorf("no filter at %s:\n%s", bucket, out)
		}
	}

	g2 := guard("10.10.11.1", "192.168.1.254", "fd00::1")
	if err := c.Modify(ctx, g1, g2); err != nil {
		t.Fatal(err)
	}
	expect([]string{"0a0a0b01", "c0a801fe"}, []string{"0a0a0a01", "0a0a0a03"})
	if out := showFilters(t, ifName, "ipv6", "3"); !strings.Contains(out, "fd000000/ffffffff at 8") {
		t.Errorf("IPv6 filter not installed:\n%s", out)
	}

	// The freed item of the shared bucket is used again.
	if err := c.Modify(ctx, g2, g1); err != nil {
		t.Fatal(err)
	}
	expect([]string{"0a0a0a01", "0a0a0b01", "0a0a0a03"}, []string{"c0a801fe"})
	if out := showFilters(t, ifName, "ipv6", "3"); strings.Contains(out, "fd000000") {
		t.Errorf("IPv6 filter not removed:\n%s", out)
	}

	// Without the in-memory record the existing rules are replaced.
	c2 := &SrcAddrGuardConfigurator{Log: c.Log}
	if err := c2.Modify(ctx, g1, g2); err != nil {
		t.Fatal(err)
	}
	expect([]string{"0a0a0b01", "c0a801fe"}, []string{"0a0a0a01", "0a0a0a03"})

	if err := c2.Delete(ctx, g2); err != nil {
		t.Fatal(err)
	}
	for proto, prio := range map[string]string{"arp": "1", "ip": "2", "ipv6": "3"} {
		if out := showFilters(t, ifName, proto, prio); strings.TrimSpace(out) != "" {
			t.Errorf("%s filters not removed:\n%s", proto, out)
		}
	}
	// Re-creating after a deletion works, i.e. no hash table is left behind.
	if err := c2.Create(ctx, g1); err != nil {
		t.Fatal(err)
	}
	expect([]string{"0a0a0a01", "0a0a0b01", "0a0a0a03"}, nil)

	// Deleting again, or without the qdisc, is not an error.
	for i := 0; i < 2; i++ {
		if err := c2.Delete(ctx, g1); err != nil {
			t.Error(err)
		}
	}
	exec.Command("tc", "qdisc", "del", "dev", ifName, "ingress").Run()
	if err := c2.Delete(ctx, g1); err != nil {
		t.Error(err)
	}
}
