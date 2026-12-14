// Copyright (c) 2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"time"

	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
)

// HandlerOptions defines options for handler
type HandlerOptions struct {
	// TpmKeyOnlyMode will use only TPM key to generate vault key
	TpmKeyOnlyMode bool
}

// Handler is an interface for handling vault operations
type Handler interface {
	RemoveDefaultVault() error
	UnlockDefaultVault() error
	SetupDeprecatedVaults() error
	SetupDefaultVault() error
	GetVaultStatuses() []*types.VaultStatus
	SetHandlerOptions(HandlerOptions)
	GetOperationalInfo() (info.DataSecAtRestStatus, string)
	// TrimVault reclaims blocks freed in the vault filesystem that were not
	// returned to the underlying storage (e.g. a ZFS zvol mounted without
	// discard). It is a no-op for handlers/platforms where this does not apply.
	// timeout is the maximum duration to wait; 0 means run to completion.
	// May block for the duration of the trim; callers run it off the agent's
	// main goroutine.
	TrimVault(timeout time.Duration) error
	// TrimmableBytes estimates how much of what the underlying storage
	// holds for the vault is blocks the vault filesystem has already freed,
	// i.e. what TrimVault could give back. It is 0 where TrimVault is a
	// no-op. The estimate is the storage-side usage minus the
	// filesystem-side usage, so it can overstate what a trim reclaims when
	// the storage allocates in units larger than the filesystem block. It
	// reads two counters and does not scan.
	TrimmableBytes() (uint64, error)
}

// GetHandler returns Handler implementation for the current persist type
func GetHandler(log *base.LogObject) Handler {
	persistFsType := persist.ReadPersistType()
	switch persistFsType {
	case types.PersistZFS:
		return &ZFSHandler{log: log}
	case types.PersistExt4:
		return &Ext4Handler{log: log}
	default:
		log.Warnf("unsupported persist type: %s", persistFsType)
		return &UnsupportedHandler{log: log}
	}
}
