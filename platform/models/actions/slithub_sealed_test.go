// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: 0016

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/base"
	"gitea.dev/modules/slithub/sealed"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunnerTokenSealed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	old, err := NewRunnerToken(ctx, 0, 1)
	require.NoError(t, err)
	now, err := NewRunnerToken(ctx, 0, 1)
	require.NoError(t, err)

	var row ActionRunnerToken
	has, err := db.GetEngine(ctx).ID(now.ID).NoAutoCondition().Get(&row)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, base.EncodeSha256(now.Token), row.TokenHash)
	assert.True(t, strings.HasPrefix(row.TokenEncrypted, sealed.Prefix))

	got, err := GetRunnerToken(ctx, now.Token)
	require.NoError(t, err)
	assert.Equal(t, now.Token, got.Token)
	assert.True(t, got.IsActive)
	got, err = GetRunnerToken(ctx, old.Token)
	require.NoError(t, err)
	assert.False(t, got.IsActive, "an inactive token is found and says so")

	for _, unknown := range []string{row.TokenHash, "zzz-unknown"} {
		_, err = GetRunnerToken(ctx, unknown)
		require.ErrorIs(t, err, util.ErrNotExist)
		assert.NotContains(t, err.Error(), unknown[:3])
	}
}
