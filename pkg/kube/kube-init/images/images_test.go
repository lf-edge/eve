// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The migration runs only on a committed partition: until the commit EVE
// can fall back to the release the update replaced, and on a node
// converted from EVE-kvm, with records in eve-user-apps and no overlayfs
// snapshot, nothing held the bring-up for it. Registration runs either
// way, and a failed migration stops it, as before.
func TestPrepareMigratesOnlyWhenCommitted(t *testing.T) {
	migrateErr := errors.New("containerd not reachable")
	for _, tt := range []struct {
		name       string
		committed  bool
		migrateErr error
		want       []string
		wantErr    bool
	}{
		{"not committed", false, nil, []string{"register"}, false},
		{"committed", true, nil, []string{"migrate", "register"}, false},
		{"committed, migration fails", true, migrateErr, []string{"migrate"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var ran []string
			err := prepare(context.Background(), tt.committed,
				func(context.Context) error {
					ran = append(ran, "migrate")
					return tt.migrateErr
				},
				func(context.Context) error {
					ran = append(ran, "register")
					return nil
				})
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, want error %v", err, tt.wantErr)
			}
			if !slices.Equal(ran, tt.want) {
				t.Errorf("ran %v, want %v", ran, tt.want)
			}
		})
	}
}
