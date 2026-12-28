// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: 0016

import (
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/contexttest"

	"github.com/markbates/goth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuth2DisabledWrongKey: tokens that cannot be read are not the mark of an account that the sync disabled.
func TestOAuth2DisabledWrongKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	src := &auth.Source{Type: auth.OAuth2, Name: "x28-signin", IsActive: true, Cfg: &oauth2.Source{Provider: "github", ClientID: "k"}}
	require.NoError(t, db.Insert(ctx, src))

	signIn := func(userID int64, externalID, token string, wrongKey bool) bool {
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})
		require.NoError(t, user_model.LinkExternalToUser(ctx, u, &user_model.ExternalLoginUser{ExternalID: externalID, UserID: u.ID, LoginSourceID: src.ID, AccessToken: token, RefreshToken: token}))
		u.IsActive = false
		require.NoError(t, user_model.UpdateUserCols(ctx, u, "is_active"))
		if wrongKey {
			defer test.MockVariableValue(&setting.SecretKey, "another-key")()
		}
		web, _ := contexttest.MockContext(t, "/user/oauth2/x28/callback", contexttest.MockContextOption{SessionStore: session.NewMockMemStore("x28-" + externalID)})
		handleOAuth2SignIn(web, src, u, goth.User{UserID: externalID, AccessToken: "new-token"})
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID}).IsActive
	}

	assert.False(t, signIn(4, "stored", "old-token", true), "disabled by an administrator: stays disabled")
	assert.True(t, signIn(5, "empty", "", false), "control: the three columns empty, so the sync disabled it")
}
