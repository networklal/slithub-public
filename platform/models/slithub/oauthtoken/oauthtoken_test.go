// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthtoken

import (
	"strconv"
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func insert(t *testing.T, grantID, userID, appID int64) *Token {
	tok := &Token{GrantID: grantID, UserID: userID, AppID: appID, Scope: "read:user", CreatedUnix: 1, ExpiresUnix: nowUnix() + 3600}
	require.NoError(t, Insert(t.Context(), tok))
	return tok
}

func TestCheckRevokedUsedAndMissing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	tok := insert(t, 7, 2, 3)
	jti := strconv.FormatInt(tok.ID, 10)

	assert.True(t, Check(ctx, "", 7, true), "no jti: token from before the slice")
	assert.False(t, Check(ctx, "999999", 7, true), "row missing")
	assert.False(t, Check(ctx, "x", 7, true), "malformed")
	assert.False(t, Check(ctx, jti, 8, true), "other grant")
	assert.True(t, Check(ctx, jti, 7, false))
	got, err := Get(ctx, jti)
	require.NoError(t, err)
	assert.Zero(t, got.UsedUnix, "check without markUsed")
	assert.True(t, Check(ctx, jti, 7, true))
	got, _ = Get(ctx, jti)
	assert.NotZero(t, got.UsedUnix)

	require.NoError(t, Revoke(ctx, tok.ID, ReasonClient, nowUnix()))
	assert.False(t, Check(ctx, jti, 7, false), "revoked")
	got, _ = Get(ctx, jti)
	assert.Equal(t, ReasonClient, got.RevokeReason)
	active, err := Active(ctx, 2, 3, "read:user", nowUnix())
	require.NoError(t, err)
	assert.Empty(t, active)
}

func TestDeleteByGrantAppUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a := insert(t, 11, 2, 20)
	insert(t, 12, 2, 21)
	insert(t, 13, 4, 22)
	old := &Token{GrantID: 14, UserID: 4, AppID: 22, Scope: "x", CreatedUnix: 1, ExpiresUnix: 1}
	require.NoError(t, Insert(ctx, old))

	require.NoError(t, DeleteByGrantOfUser(ctx, 11, 3))
	g, _ := Get(ctx, strconv.FormatInt(a.ID, 10))
	assert.NotNil(t, g, "other user: kept")
	require.NoError(t, DeleteByGrantOfUser(ctx, 11, 2))
	g, _ = Get(ctx, strconv.FormatInt(a.ID, 10))
	assert.Nil(t, g)

	require.NoError(t, SetAppScopes(ctx, 21, []string{"read:user"}, 2))
	require.NoError(t, DeleteByApp(ctx, 21))
	s, err := GetAppScopes(ctx, 21)
	require.NoError(t, err)
	assert.Nil(t, s)
	active, _ := Active(ctx, 2, 21, "read:user", nowUnix())
	assert.Empty(t, active)

	require.NoError(t, DeleteExpired(ctx, 4, 22, nowUnix()))
	g, _ = Get(ctx, strconv.FormatInt(old.ID, 10))
	assert.Nil(t, g, "expired row deleted")
	n, err := DeleteByUser(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestAppScopesRoundTrip(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	s, err := GetAppScopes(ctx, 30)
	require.NoError(t, err)
	assert.Nil(t, s)
	require.NoError(t, SetAppScopes(ctx, 30, []string{"openid", "read:user"}, 2))
	require.NoError(t, SetAppScopes(ctx, 30, []string{"read:repository", "read:user"}, 5))
	s, _ = GetAppScopes(ctx, 30)
	assert.Equal(t, []string{"read:repository", "read:user"}, s)
	require.NoError(t, SetAppScopes(ctx, 30, nil, 2))
	s, _ = GetAppScopes(ctx, 30)
	assert.Nil(t, s)
}
