// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVolumesSnapshotStateString(t *testing.T) {
	cases := []struct {
		state VolumesSnapshotState
		want  string
	}{
		{VolumesSnapshotStateCreating, "Creating"},
		{VolumesSnapshotStateCreated, "Created"},
		{VolumesSnapshotStateRollingBack, "RollingBack"},
		{VolumesSnapshotStateDeleting, "Deleting"},
		{VolumesSnapshotState(0), "Unspecified"},
		{VolumesSnapshotState(99), "Unspecified"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.state.String())
	}
}

// VolumesSnapshotStatus.Busy: a state other than Created says what volumemgr
// does with the snapshot, or what it failed at if the error is set.

func TestVolumesSnapshotStatusBusy(t *testing.T) {
	for _, state := range []VolumesSnapshotState{
		VolumesSnapshotStateCreating, VolumesSnapshotStateRollingBack, VolumesSnapshotStateDeleting,
	} {
		status := VolumesSnapshotStatus{State: state}
		assert.True(t, status.Busy(), state.String())
		status.SetErrorWithSourceAndDescription(ErrorDescription{Error: "qemu-img failed"}, VolumesSnapshotStatus{})
		assert.False(t, status.Busy(), state.String())
		// After a boot the images of a failed action are checked first.
		status.Verifying = true
		assert.True(t, status.Busy(), state.String())
	}
	assert.False(t, VolumesSnapshotStatus{State: VolumesSnapshotStateCreated}.Busy())
}
