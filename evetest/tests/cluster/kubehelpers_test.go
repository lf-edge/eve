// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cluster_test

import (
	"fmt"
	"net"
	"time"

	"github.com/lf-edge/eve/evetest"
	// revive:disable:dot-imports
	. "github.com/onsi/gomega"
)

const (
	// appImageName and appImageTag identify the test app image used by the
	// workloads of the Kubernetes networking tests. It bundles sshd
	// (root/testpassword), curl, dig/getent and iproute2.
	appImageName = "lfedge/evetest-ubuntu-ctr"
	appImageTag  = "1.2"
)

// firstIPv4 returns the first IPv4 address in ips, failing the test with a
// descriptive message (naming what ips was supposed to be) if there is none.
func firstIPv4(t *WithT, ips []net.IP, what string) net.IP {
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	t.Expect(false).To(BeTrue(), "no IPv4 address found for %s (addresses: %v)", what, ips)
	return nil
}

// waitForPodReady blocks until pod in namespace reports Ready.
func waitForPodReady(t *WithT, device *evetest.EdgeDevice, namespace, pod string,
	timeout time.Duration) {

	evetest.Logger().Infof("Waiting (up to %s) for pod %s/%s to become Ready",
		timeout, namespace, pod)
	script := fmt.Sprintf(
		"eve exec kube kubectl wait --for=condition=Ready pod/%s -n %s --timeout=%ds",
		pod, namespace, int(timeout.Seconds()))
	_, _, err := device.RunShellScript(script, timeout+30*time.Second, 0)
	t.Expect(err).ToNot(HaveOccurred(), "wait for pod %s/%s to become Ready", namespace, pod)
}
