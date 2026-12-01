// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"strings"
	"testing"
)

// TestDecidePass pins which node runs a release's component pass: the
// last node to boot the release, after its commit; every other node
// only records the version once the components are at target.
func TestDecidePass(t *testing.T) {
	const rel = "17.13.0-k"
	cases := []struct {
		name       string
		v          passView
		want       passAction
		wantReason string
	}{
		{
			name:       "first node boots the release under test",
			v:          passView{release: rel, behind: []string{"node-1", "node-2"}, underTest: true},
			want:       passWait,
			wantReason: "waiting for nodes node-1, node-2 to run " + rel,
		},
		{
			name: "earlier node after its commit, rollout not done",
			v:    passView{release: rel, behind: []string{"node-1"}},
			want: passWait,
		},
		{
			name: "last node boots the release under test",
			v:    passView{release: rel, underTest: true},
			want: passClaimAndWait,
		},
		{
			name: "owner waits for its commit",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimIsMine: true, underTest: true},
			want:       passWait,
			wantReason: "waiting for this node's EVE image to be committed",
		},
		{
			name: "owner after its commit",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimIsMine: true},
			want: passRun,
		},
		{
			name: "earlier node while the owner runs",
			v:    passView{release: rel, claimNode: "node-1", claimRelease: rel},
			want: passWait, wantReason: "component pass claimed by node-1",
		},
		{
			name: "earlier node waits on a claim even at target",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				atTarget: true},
			want: passWait,
		},
		{
			name: "earlier node after the owner released",
			v:    passView{release: rel, atTarget: true},
			want: passRecord,
		},
		{
			name: "committed node, no claim yet, components not at target",
			v:    passView{release: rel},
			want: passWait, wantReason: "waiting for the last node to run " + rel +
				" to claim the component pass",
		},
		{
			name: "claim of a removed node is taken over",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimNodeGone: true},
			want: passClaimAndRun,
		},
		{
			name: "claim of a removed node, taker under test",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimNodeGone: true, underTest: true},
			want: passClaimAndWait,
		},
		{
			name: "claim of an earlier release counts as none",
			v: passView{release: rel, claimNode: "node-1", claimRelease: "17.12.0-k",
				underTest: true},
			want: passClaimAndWait,
		},
		{
			name: "release with no component change records at once",
			v:    passView{release: rel, behind: []string{"node-1"}, atTarget: true},
			want: passRecord,
		},
		{
			name: "single node under test",
			v:    passView{release: rel, underTest: true},
			want: passClaimAndWait,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := decidePass(tc.v)
			if got != tc.want {
				t.Fatalf("decidePass = %v (%q), want %v", got, reason, tc.want)
			}
			if tc.wantReason != "" && reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", reason, tc.wantReason)
			}
			if got == passWait && strings.TrimSpace(reason) == "" {
				t.Error("a wait must say why")
			}
		})
	}
}
