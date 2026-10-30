// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllerconn

import (
	"context"
	"net"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"
)

// dialAndGetTOS dials a local listener with the given DSCP and returns
// the TOS (IPv4) or traffic class (IPv6) of the client socket.
func dialAndGetTOS(t *testing.T, loopback string, dscp uint8) int {
	g := NewWithT(t)
	listener, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", loopback, err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			conn.Close()
		}
	}()

	dialer := &DialerWithSrcIP{
		LocalIP: net.ParseIP(loopback),
		Timeout: 5 * time.Second,
		DSCP:    dscp,
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	g.Expect(err).ToNot(HaveOccurred())
	defer conn.Close()

	rawConn, err := conn.(*net.TCPConn).SyscallConn()
	g.Expect(err).ToNot(HaveOccurred())
	var tos int
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		if net.ParseIP(loopback).To4() != nil {
			tos, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS)
		} else {
			tos, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS)
		}
	})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(sockErr).ToNot(HaveOccurred())
	return tos
}

func TestDialerDSCP(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(dialAndGetTOS(t, loopback, 46)).To(Equal(46 << 2))
			g.Expect(dialAndGetTOS(t, loopback, 10)).To(Equal(10 << 2))
			g.Expect(dialAndGetTOS(t, loopback, 0)).To(Equal(0))
		})
	}
}

func TestSetMgmtDSCP(t *testing.T) {
	g := NewWithT(t)
	defer SetMgmtDSCP(0)
	g.Expect(GetMgmtDSCP()).To(BeZero())
	SetMgmtDSCP(46)
	g.Expect(GetMgmtDSCP()).To(Equal(uint32(46)))
	SetMgmtDSCP(0)
	g.Expect(GetMgmtDSCP()).To(BeZero())
}
