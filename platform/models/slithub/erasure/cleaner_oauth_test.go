// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure_test

import (
	"testing"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthCleaners(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const uid = 2
	require.NoError(t, slithub_oauthtoken_model.Insert(ctx, &slithub_oauthtoken_model.Token{GrantID: 1, UserID: uid, AppID: 1, Scope: "read:user", CreatedUnix: 1, ExpiresUnix: 2}))
	require.NoError(t, slithub_oauthtoken_model.SetAppScopes(ctx, 900, []string{"read:user"}, uid))

	_, err := erasure_model.RunCleaners(ctx, uid)
	require.NoError(t, err)
	n, err := db.GetEngine(ctx).Where("user_id = ?", uid).Count(new(slithub_oauthtoken_model.Token))
	require.NoError(t, err)
	assert.Zero(t, n)
	row := &slithub_oauthtoken_model.AppScope{}
	has, err := db.GetEngine(ctx).ID(900).Get(row)
	require.NoError(t, err)
	assert.True(t, has, "the scope list stays with its application")
	assert.Zero(t, row.UpdatedBy)
	names := erasure_model.CleanerNames()
	assert.Contains(t, names, "slithub_oauth_token")
	assert.Contains(t, names, "slithub_oauth_app_scope.updated_by")
}
