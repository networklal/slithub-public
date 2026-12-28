// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/container"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLockedUsersData (contract S22 6(b), BR-IAM-06-016 #1): a locked user is in the set of the admin user list, an
// unlocked one and one whose lock ended are not.
func TestLockedUsersData(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	now := time.Now().Unix()
	require.NoError(t, db.Insert(t.Context(),
		&slithub_signin_model.SigninLock{UserID: 2, LockedUntilUnix: timeutil.TimeStamp(now + 3600)},
		&slithub_signin_model.SigninLock{UserID: 4, LockedUntilUnix: timeutil.TimeStamp(now - 60)},
	))
	ctx, _ := contexttest.MockContext(t, "GET /-/admin/users")
	contexttest.LoadUser(t, ctx, 1)
	LockedUsersData(ctx)
	require.False(t, ctx.Written())
	set, ok := ctx.Data["SlithubLockedUsers"].(container.Set[int64])
	require.True(t, ok)
	assert.True(t, set.Contains(2))
	assert.False(t, set.Contains(4))
	assert.False(t, set.Contains(5))
}
