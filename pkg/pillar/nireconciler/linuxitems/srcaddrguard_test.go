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

func filters(t *testing.T, ifName, protocol, prio string) string {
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
	logger := logrus.StandardLogger()
	c := &SrcAddrGuardConfigurator{Log: base.NewSourceLogObject(logger, "test", 1)}
	ctx := context.Background()
	netIf := genericitems.NetworkIf{IfName: ifName}
	guard1 := SrcAddrGuard{NetIf: netIf,
		DeniedIPs: []net.IP{net.ParseIP("10.10.10.1"), net.ParseIP("10.10.10.3")}}
	guard2 := SrcAddrGuard{NetIf: netIf,
		DeniedIPs: []net.IP{net.ParseIP("192.168.1.254")}}

	if err := c.Create(ctx, guard1); err != nil {
		t.Fatal(err)
	}
	prio1 := filters(t, ifName, "arp", "1")
	for _, match := range []string{"0a0a/0000ffff at 12", "0a010000/ffff0000 at 16",
		"0a030000/ffff0000 at 16", "gact action drop"} {
		if !strings.Contains(prio1, match) {
			t.Errorf("prio 1 filters lack %q:\n%s", match, prio1)
		}
	}

	// IP packets are dropped by source address, in the priority after the ARP one.
	ip1 := filters(t, ifName, "ip", "2")
	for _, match := range []string{"0a0a0a01/ffffffff at 12", "0a0a0a03/ffffffff at 12"} {
		if !strings.Contains(ip1, match) {
			t.Errorf("prio 2 filters lack %q:\n%s", match, ip1)
		}
	}
	// An IPv6 address needs no ARP or IPv4 filter.
	guard6 := SrcAddrGuard{NetIf: netIf, DeniedIPs: []net.IP{net.ParseIP("fd00::1")}}
	if err := c.Modify(ctx, guard1, guard6); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "ipv6", "6"); !strings.Contains(out, "fd000000/ffffffff at 8") {
		t.Errorf("prio 6 filters not installed:\n%s", out)
	}
	// The fallback on kernel state recognizes a generation without ARP filters.
	if gen, err := c.usedGen(ifName); err != nil || gen != guardGenB {
		t.Errorf("usedGen = %d, %v", gen, err)
	}
	if err := c.Modify(ctx, guard6, guard1); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "ipv6", "6"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 6 filters not removed:\n%s", out)
	}

	if err := c.Modify(ctx, guard1, guard2); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "arp", "1"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 1 filters not removed:\n%s", out)
	}
	prio4 := filters(t, ifName, "arp", "4")
	if !strings.Contains(prio4, "c0a8/0000ffff at 12") ||
		!strings.Contains(prio4, "01fe0000/ffff0000 at 16") {
		t.Errorf("unexpected prio 4 filters:\n%s", prio4)
	}

	if err := c.Modify(ctx, guard2, guard1); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "arp", "4"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 4 filters not removed:\n%s", out)
	}
	if out := filters(t, ifName, "arp", "1"); !strings.Contains(out, "0a030000/ffff0000 at 16") {
		t.Errorf("prio 1 filters not installed:\n%s", out)
	}

	if err := c.Delete(ctx, guard1); err != nil {
		t.Fatal(err)
	}
	for _, prio := range []string{"1", "4"} {
		if out := filters(t, ifName, "arp", prio); strings.TrimSpace(out) != "" {
			t.Errorf("prio %s filters not removed:\n%s", prio, out)
		}
	}
	// Deleting again, or without the qdisc, is not an error.
	if err := c.Delete(ctx, guard1); err != nil {
		t.Error(err)
	}
	exec.Command("tc", "qdisc", "del", "dev", ifName, "ingress").Run()
	if err := c.Delete(ctx, guard1); err != nil {
		t.Error(err)
	}
}

// A failed removal of the previous rules leaves both priorities populated. The
// next Modify must replace the stale set, keeping the current one until the new
// rules are in place.
func TestSrcAddrGuardConfiguratorStalePrio(t *testing.T) {
	const ifName = "srcguard1"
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
	g1, g2, g3 := guard("10.10.10.1"), guard("10.10.10.2"), guard("10.10.10.3")

	if err := c.Create(ctx, g1); err != nil {
		t.Fatal(err)
	}
	if err := c.Modify(ctx, g1, g2); err != nil {
		t.Fatal(err)
	}
	// g2 is live under prio 4. Simulate a failed removal of g1 (prio 1).
	if err := c.addRules(g1, guardGenA); err != nil {
		t.Fatal(err)
	}
	if err := c.Modify(ctx, g2, g3); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "arp", "4"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 4 filters not removed:\n%s", out)
	}
	out := filters(t, ifName, "arp", "1")
	if !strings.Contains(out, "0a030000/ffff0000 at 16") {
		t.Errorf("new rules missing under prio 1:\n%s", out)
	}
	for _, stale := range []string{"0a010000/ffff0000 at 16", "0a020000/ffff0000 at 16"} {
		if strings.Contains(out, stale) {
			t.Errorf("stale rule %q survived under prio 1:\n%s", stale, out)
		}
	}

	// Without the in-memory record the configurator falls back to the kernel state.
	c2 := &SrcAddrGuardConfigurator{Log: c.Log}
	if err := c2.Modify(ctx, g3, g1); err != nil {
		t.Fatal(err)
	}
	if out := filters(t, ifName, "arp", "1"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 1 filters not removed:\n%s", out)
	}
	if out := filters(t, ifName, "arp", "4"); !strings.Contains(out, "0a010000/ffff0000 at 16") {
		t.Errorf("new rules missing under prio 4:\n%s", out)
	}
}
