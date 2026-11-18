// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"strings"
	"testing"
)

// TestDecidePass pins which node runs a release's component pass: a
// committed node, once every node runs the release and has committed
// it; every other node only records the version once the components
// are at target.
func TestDecidePass(t *testing.T) {
	const rel = "17.13.0-k"
	cases := []struct {
		name       string
		v          passView
		want       passAction
		wantReason string
	}{
		{
			name:       "node under test waits for its commit",
			v:          passView{release: rel, behind: []string{"node-1", "node-2"}, underTest: true},
			want:       passWait,
			wantReason: "waiting for this node's EVE image to be committed",
		},
		{
			name:       "committed node, rollout not done",
			v:          passView{release: rel, behind: []string{"node-1", "node-2"}},
			want:       passWait,
			wantReason: "waiting for nodes node-1, node-2 to run " + rel,
		},
		{
			name:       "committed node, another node still under test",
			v:          passView{release: rel, uncommitted: []string{"node-2"}},
			want:       passWait,
			wantReason: "waiting for nodes node-2 to commit " + rel,
		},
		{
			name: "every node committed claims and runs",
			v:    passView{release: rel},
			want: passClaimAndRun,
		},
		{
			name: "single node after its commit",
			v:    passView{release: rel},
			want: passClaimAndRun,
		},
		{
			name: "single node under test",
			v:    passView{release: rel, underTest: true},
			want: passWait,
		},
		{
			name: "owner of the claim runs",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimIsMine: true},
			want: passRun,
		},
		{
			name: "other node while the owner runs",
			v:    passView{release: rel, claimNode: "node-1", claimRelease: rel},
			want: passWait, wantReason: "component pass claimed by node-1",
		},
		{
			name: "other node waits on a claim even at target",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				atTarget: true},
			want: passWait,
		},
		{
			name: "other node after the owner released",
			v:    passView{release: rel, atTarget: true},
			want: passRecord,
		},
		{
			name: "release with no component change records at once",
			v: passView{release: rel, behind: []string{"node-1"},
				uncommitted: []string{"node-2"}, atTarget: true},
			want: passRecord,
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
			want: passWait,
		},
		{
			name: "claim of a removed node, another node uncommitted",
			v: passView{release: rel, claimNode: "node-1", claimRelease: rel,
				claimNodeGone: true, uncommitted: []string{"node-2"}},
			want: passWait,
		},
		{
			name: "claim of an earlier release counts as none",
			v:    passView{release: rel, claimNode: "node-1", claimRelease: "17.12.0-k"},
			want: passClaimAndRun,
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

// TestCommitMarkPatch pins the merge patch for the commit mark: a
// committed node sets the release, and any other node deletes it.
func TestCommitMarkPatch(t *testing.T) {
	for release, want := range map[string]string{
		"17.13.0-k": `{"metadata":{"annotations":{"eve.lfedge.org/committed-release":"17.13.0-k"}}}`,
		"":          `{"metadata":{"annotations":{"eve.lfedge.org/committed-release":null}}}`,
	} {
		got, err := commitMarkPatch(release)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("commitMarkPatch(%q) = %s, want %s", release, got, want)
		}
	}
}
