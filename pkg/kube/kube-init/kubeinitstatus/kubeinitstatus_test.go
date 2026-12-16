// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package kubeinitstatus

import (
	"testing"

	"github.com/lf-edge/eve/pkg/kube/kube-init/role"
)

// TestSeedCacheKeepsKubeRolePublicationInWitness verifies that what the
// witness publishes about itself does not replace the kube role's
// publication that it reads back through Get.
func TestSeedCacheKeepsKubeRolePublicationInWitness(t *testing.T) {
	t.Cleanup(ResetForTest)
	t.Cleanup(role.Override(role.Witness))

	// The kube role's publication, as delivered by the subscription.
	handleCreate(nil, "global", KubeInitStatus{Membership: "Member"})
	// The witness's own status on a CONFIGURING retry.
	seedCache(KubeInitStatus{Membership: "JoinPending"})

	if got := Get().Membership; got != "Member" {
		t.Fatalf("witness cache holds Membership %q, want the kube role's %q",
			got, "Member")
	}
}

// TestSeedCacheInKubeRole verifies that the kube role sees its own latest
// publication through Get right after publishing it.
func TestSeedCacheInKubeRole(t *testing.T) {
	t.Cleanup(ResetForTest)
	t.Cleanup(role.Override(role.Kube))

	seedCache(KubeInitStatus{Membership: "Member"})

	if got := Get().Membership; got != "Member" {
		t.Fatalf("kube role cache holds Membership %q, want %q", got, "Member")
	}
}
