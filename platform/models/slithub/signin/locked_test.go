// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLockedUserIDs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const now = 1_000_000
	require.NoError(t, db.Insert(ctx, &SigninLock{UserID: 2, LockedUntilUnix: now + 60}))
	require.NoError(t, db.Insert(ctx, &SigninLock{UserID: 4, LockedUntilUnix: now - 1}))
	require.NoError(t, db.Insert(ctx, &SigninLock{UserID: 5, Failures: 2}))
	ids, err := LockedUserIDs(ctx, now)
	require.NoError(t, err)
	assert.Equal(t, []int64{2}, ids)
}
