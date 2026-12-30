// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package vaultmgr

import (
	"errors"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublishEncryptedVaultKeyRetries(t *testing.T) {
	savedLog, savedEncrypt := log, encryptVaultKey
	t.Cleanup(func() { log, encryptVaultKey = savedLog, savedEncrypt })
	log = base.NewSourceLogObject(logrus.StandardLogger(), agentName, 1)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.EncryptedVaultKeyFromDevice{},
	})
	require.NoError(t, err)
	ctx := &vaultMgrContext{pubVaultKeyFromDevice: pub}

	tpmErr := errors.New("TPM open failed")
	failures := 2
	encryptVaultKey = func(in []byte, _ bool) ([]byte, error) {
		if failures > 0 {
			failures--
			return nil, tpmErr
		}
		return in, nil
	}

	err = publishEncryptedVaultKey(ctx, types.DefaultVaultName, []byte("key"))
	assert.ErrorIs(t, err, tpmErr)
	assert.NotNil(t, ctx.vaultKeyRetry)
	assert.Equal(t, vaultKeyRetryMin, ctx.vaultKeyRetryDelay)
	assert.Empty(t, pub.GetAll())

	err = publishEncryptedVaultKey(ctx, types.DefaultVaultName, ctx.pendingVaultKey)
	assert.ErrorIs(t, err, tpmErr)
	assert.Equal(t, 2*vaultKeyRetryMin, ctx.vaultKeyRetryDelay)

	err = publishEncryptedVaultKey(ctx, types.DefaultVaultName, ctx.pendingVaultKey)
	require.NoError(t, err)
	assert.Nil(t, ctx.pendingVaultKey)
	assert.Nil(t, ctx.vaultKeyRetry)
	assert.Len(t, pub.GetAll(), 1)
}
