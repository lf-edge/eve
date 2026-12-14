// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"fmt"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"k8s.io/client-go/kubernetes"
)

// TieBreakerConfigApplied reports whether kube-init has applied the
// tie-breaker config for the tie-breaker device tieBreakerUUID and, when
// it has not, why. Only the stamp on the tie-breaker's own node counts:
// a replaced storage node comes without one, and that must not hold
// anything up.
func TieBreakerConfigApplied(tieBreakerUUID string) (bool, string) {
	client, err := getNodeClient()
	if err != nil {
		return false, err.Error()
	}
	return tieBreakerConfigAppliedWithClient(client, tieBreakerUUID)
}

func tieBreakerConfigAppliedWithClient(client kubernetes.Interface,
	tieBreakerUUID string) (bool, string) {
	node, err := getNodeByUUIDWithClient(client, tieBreakerUUID)
	if err != nil {
		return false, err.Error()
	}
	if node.Labels[types.TieBreakerConfigAppliedLabel] != types.TieBreakerConfigAppliedValue {
		return false, fmt.Sprintf("tie-breaker config not applied on node %s yet",
			node.Name)
	}
	return true, ""
}
