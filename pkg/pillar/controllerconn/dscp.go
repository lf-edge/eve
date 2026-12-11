// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllerconn

import (
	"sync/atomic"
	"syscall"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"golang.org/x/sys/unix"
)

// mgmtDSCP is shared by all Clients of the process, because agents running
// inside zedbox share one process and all of them follow the same config property.
var mgmtDSCP atomic.Uint32

// SetMgmtDSCP sets the DSCP value (0-63) applied to connections opened from now on
// by SendOnIntf (and the functions built on it). Zero disables the marking.
// Agents call it from their GlobalConfig handlers with the value of
// network.mgmt.dscp.
func SetMgmtDSCP(dscp uint32) {
	mgmtDSCP.Store(dscp & 0x3f)
}

// GetMgmtDSCP returns the DSCP value currently applied to management connections.
func GetMgmtDSCP() uint32 {
	return mgmtDSCP.Load()
}

// dscpControl returns a net.Dialer.Control function that sets the DSCP of the socket
// (IP_TOS for IPv4, IPV6_TCLASS for IPv6). A failure is logged and the connection
// is opened unmarked, so that a DSCP problem never breaks controller connectivity.
func dscpControl(log *base.LogObject, dscp uint8) func(network, address string,
	c syscall.RawConn) error {
	tos := int(dscp) << 2
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			switch network {
			case "tcp6", "udp6":
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, tos)
			default:
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, tos)
			}
		})
		if err == nil {
			err = sockErr
		}
		if err != nil && log != nil {
			log.Warnf("Failed to set DSCP %d for connection to %s (%s): %v",
				dscp, address, network, err)
		}
		return nil
	}
}
