// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauth2 // slithub: 0016

import (
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSourceSealed(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "oauth2-sealed-key")()
	src := &Source{Provider: "github", ClientID: "k", ClientSecret: "client-mark"}
	bs, err := src.ToDB()
	require.NoError(t, err)
	assert.NotContains(t, string(bs), "client-mark")
	assert.Equal(t, "client-mark", src.ClientSecret, "ToDB leaves the object")
	assert.Empty(t, src.ClientSecretEncrypt)

	got := &Source{}
	require.NoError(t, got.FromDB(bs))
	assert.Equal(t, "client-mark", got.ClientSecret)

	require.NoError(t, (&Source{}).FromDB([]byte("null")), "a cfg of JSON null")

	defer test.MockVariableValue(&setting.SecretKey, "another-key")()
	wrong := &Source{}
	require.NoError(t, wrong.FromDB(bs), "a wrong key closes no sign-in page")
	assert.Empty(t, wrong.ClientSecret)
	saved, err := wrong.ToDB()
	require.NoError(t, err)
	cfg := map[string]any{}
	require.NoError(t, json.Unmarshal(saved, &cfg))
	assert.Equal(t, got.ClientSecretEncrypt, cfg["ClientSecretEncrypt"], "a save under a wrong key loses nothing")
}

func TestRefreshWrongKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestOAuth2.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	source := &Source{Provider: "fake", ConfigBase: auth.ConfigBase{AuthSource: &auth.Source{ID: 77, Type: auth.OAuth2, Name: "fake", IsActive: true, IsSyncEnabled: true}}}
	add := func(externalID string) *user_model.User {
		u := &user_model.User{Name: externalID, Email: externalID + "@example.com", LoginName: externalID, LoginType: auth.OAuth2, LoginSource: 77}
		require.NoError(t, user_model.CreateUser(ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{}))
		require.NoError(t, user_model.LinkExternalToUser(ctx, u, &user_model.ExternalLoginUser{ExternalID: externalID, UserID: u.ID, LoginSourceID: 77, RefreshToken: "valid", ExpiresAt: time.Now().Add(-time.Hour)}))
		return u
	}
	first := add("a-unreadable")
	add("b-readable")
	// a value that was sealed with another key
	_, err := db.GetEngine(ctx).Exec("UPDATE external_login_user SET refresh_token = ? WHERE external_id = ?", "slenc1:00", "a-unreadable")
	require.NoError(t, err)

	require.NoError(t, source.Sync(ctx, true))

	got, _, err := user_model.GetExternalLogin(ctx, 77, "a-unreadable")
	require.NoError(t, err)
	assert.Equal(t, "slenc1:00", got.RefreshTokenSealed)
	u, err := user_model.GetUserByID(ctx, first.ID)
	require.NoError(t, err)
	assert.Equal(t, first.IsActive, u.IsActive)
	got, _, err = user_model.GetExternalLogin(ctx, 77, "b-readable")
	require.NoError(t, err)
	assert.Equal(t, []string{"token", "refresh"}, []string{got.AccessToken, got.RefreshToken})
}
