// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestTieBreakerConfigApplied(t *testing.T) {
	const tieUUID = "4b1f6c4e-0d3a-4c55-9a51-6c1f2b0e7d10"
	node := func(name, uuid string, labels map[string]string) *corev1.Node {
		l := map[string]string{nodeUUIDLabel: uuid}
		for k, v := range labels {
			l[k] = v
		}
		return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: l}}
	}
	stamp := map[string]string{types.TieBreakerConfigAppliedLabel: types.TieBreakerConfigAppliedValue}

	tests := []struct {
		name    string
		nodes   []*corev1.Node
		applied bool
	}{
		{name: "no node yet",
			nodes: []*corev1.Node{node("n1", "other", stamp)}},
		{name: "not stamped",
			nodes: []*corev1.Node{node("tb", tieUUID, nil)}},
		{name: "stamped",
			nodes: []*corev1.Node{node("tb", tieUUID, stamp)}, applied: true},
		{name: "only another node stamped",
			nodes: []*corev1.Node{node("tb", tieUUID, nil), node("n1", "other", stamp)}},
		{name: "wrong value",
			nodes: []*corev1.Node{node("tb", tieUUID,
				map[string]string{types.TieBreakerConfigAppliedLabel: "0"})}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			for _, n := range tc.nodes {
				assert.NoError(t, client.Tracker().Add(n))
			}
			applied, why := tieBreakerConfigAppliedWithClient(client, tieUUID)
			assert.Equal(t, tc.applied, applied)
			assert.Equal(t, tc.applied, why == "", "why: %q", why)
		})
	}
}
