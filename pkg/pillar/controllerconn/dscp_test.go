// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllerconn

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// dialAndGetTOS dials a local listener with the given DSCP and returns
// the TOS (IPv4) or traffic class (IPv6) of the client socket.
func dialAndGetTOS(t *testing.T, loopback string, dscp uint8) int {
	t.Helper()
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
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	rawConn, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn failed: %v", err)
	}
	var tos int
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		if net.ParseIP(loopback).To4() != nil {
			tos, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS)
		} else {
			tos, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS)
		}
	})
	if err == nil {
		err = sockErr
	}
	if err != nil {
		t.Fatalf("failed to read TOS: %v", err)
	}
	return tos
}

func TestDialerDSCP(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			for _, dscp := range []uint8{46, 10, 0} {
				if tos := dialAndGetTOS(t, loopback, dscp); tos != int(dscp)<<2 {
					t.Errorf("DSCP %d: got TOS %#x, want %#x", dscp, tos, int(dscp)<<2)
				}
			}
		})
	}
}
