// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: 0016

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/sealed"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExternalLoginSealed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	link := &user_model.ExternalLoginUser{ExternalID: "x28", UserID: u.ID, LoginSourceID: 77}
	check := func(mark string) {
		t.Helper()
		for _, col := range []string{"access_token", "access_token_secret", "refresh_token"} {
			var v string
			has, err := db.GetEngine(ctx).SQL("SELECT "+col+" FROM external_login_user WHERE external_id = ?", "x28").Get(&v)
			require.NoError(t, err)
			require.True(t, has)
			assert.True(t, strings.HasPrefix(v, sealed.Prefix), col)
			assert.NotContains(t, v, mark, col)
		}
		got, ok, err := user_model.GetExternalLogin(ctx, 77, "x28")
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, []string{"a-" + mark, "s-" + mark, "r-" + mark}, []string{got.AccessToken, got.AccessTokenSecret, got.RefreshToken})
	}
	set := func(mark string) {
		link.AccessToken, link.AccessTokenSecret, link.RefreshToken = "a-"+mark, "s-"+mark, "r-"+mark
	}

	set("one")
	require.NoError(t, user_model.LinkExternalToUser(ctx, u, link))
	check("one")
	set("two")
	require.NoError(t, user_model.UpdateExternalUserByExternalID(ctx, link))
	check("two")
	set("three")
	require.NoError(t, user_model.EnsureLinkExternalToUser(ctx, link))
	check("three")
}
