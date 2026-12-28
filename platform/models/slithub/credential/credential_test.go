// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenUsable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// S15: a lifetime above token.max_lifetime_days blocks the token, so the fixtures (created in 2000) start now
	_, err := db.GetEngine(ctx).Exec("UPDATE access_token SET created_unix = ? WHERE id IN (1, 2)", int64(timeutil.TimeStampNow()))
	require.NoError(t, err)
	assert.True(t, TokenUsable(ctx, 1))
	require.NoError(t, db.Insert(ctx, &TokenExpiry{TokenID: 1, ExpiresUnix: timeutil.TimeStampNow() + 3600}))
	assert.True(t, TokenUsable(ctx, 1))
	require.NoError(t, db.Insert(ctx, &TokenExpiry{TokenID: 2, ExpiresUnix: timeutil.TimeStampNow() - 1}))
	assert.False(t, TokenUsable(ctx, 2))
}
