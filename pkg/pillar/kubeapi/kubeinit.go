// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
)

// kubeInitSocket is kube-init's control socket (a var so tests can override it).
var kubeInitSocket = "/run/k3s-supervisor.sock"

// PrepareKubeForReboot asks kube-init to stop k3s and make the system images
// survive the reboot, and returns its "OK: ..." reply. kube-init works for
// minutes, so the wait is bounded by ctx only.
func PrepareKubeForReboot(ctx context.Context) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", kubeInitSocket)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", kubeInitSocket, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return "", fmt.Errorf("set deadline on %s: %w", kubeInitSocket, err)
		}
	}
	if _, err := fmt.Fprintln(conn, "prepare-reboot"); err != nil {
		return "", fmt.Errorf("write %s: %w", kubeInitSocket, err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	reply = strings.TrimSpace(reply)
	if reply == "" && err != nil {
		return "", fmt.Errorf("read %s: %w", kubeInitSocket, err)
	}
	if !strings.HasPrefix(reply, "OK:") {
		return "", fmt.Errorf("kube-init: %s", reply)
	}
	return reply, nil
}
