// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestFstrimBinaryExists verifies that fstrim is present on PATH. TrimVault
// depends on it; a missing binary would silently fail at runtime on first boot.
func TestFstrimBinaryExists(t *testing.T) {
	_, err := exec.LookPath("fstrim")
	assert.NoError(t, err, "fstrim must be present on PATH; TrimVault will fail without it")
}

func TestFsUsedBytes(t *testing.T) {
	assert.Equal(t, uint64(0), fsUsedBytes(1000, 1000))
	assert.Equal(t, uint64(100), fsUsedBytes(1000, 900))
	// a full filesystem uses the whole zvol, its metadata included
	assert.Equal(t, uint64(1000), fsUsedBytes(1000, 0))
	assert.Equal(t, uint64(0), fsUsedBytes(1000, 2000))
}

func TestTrimmableFromUsage(t *testing.T) {
	assert.Equal(t, uint64(0), trimmableFromUsage(0, 0))
	assert.Equal(t, uint64(0), trimmableFromUsage(100, 100))
	assert.Equal(t, uint64(900), trimmableFromUsage(1000, 100))
	// ext4 grew between the two reads
	assert.Equal(t, uint64(0), trimmableFromUsage(100, 1000))
}
