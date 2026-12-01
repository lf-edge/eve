// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestKubevirtUpgradeAllowed(t *testing.T) {
	steps := []kubevirtUpgradeStep{{from: "v1.7.3", to: "v1.8.4"}}
	cases := []struct {
		name     string
		from, to string
		steps    []kubevirtUpgradeStep
		wantErr  bool
	}{
		{name: "same version", from: "v1.7.3", to: "v1.7.3"},
		{name: "patch up", from: "v1.7.3", to: "v1.7.4"},
		{name: "minor up without a table", from: "v1.7.3", to: "v1.8.4", wantErr: true},
		{name: "validated minor step", from: "v1.7.3", to: "v1.8.4", steps: steps},
		{name: "minor step needs the exact source", from: "v1.7.4", to: "v1.8.4",
			steps: steps, wantErr: true},
		{name: "minor step needs the exact destination", from: "v1.7.3", to: "v1.8.3",
			steps: steps, wantErr: true},
		{name: "two minors up", from: "v1.7.3", to: "v1.9.0", steps: steps, wantErr: true},
		{name: "patch down", from: "v1.8.4", to: "v1.8.3", wantErr: true},
		{name: "minor down", from: "v1.8.4", to: "v1.7.3", steps: steps, wantErr: true},
		{name: "unparsable source", from: "", to: "v1.8.4", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := kubevirtUpgradeAllowed(tc.from, tc.to, tc.steps)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// TestValidatedKubevirtSteps keeps the table to what it is for: exact
// pairs that the patch-only rule would refuse.
func TestValidatedKubevirtSteps(t *testing.T) {
	for _, step := range validatedKubevirtSteps {
		if err := kubevirtUpgradeAllowed(step.from, step.to, nil); err == nil {
			t.Errorf("%s -> %s is allowed without the table", step.from, step.to)
		}
		if err := kubevirtUpgradeAllowed(step.from, step.to,
			validatedKubevirtSteps); err != nil {
			t.Errorf("%s -> %s: %v", step.from, step.to, err)
		}
	}
}
