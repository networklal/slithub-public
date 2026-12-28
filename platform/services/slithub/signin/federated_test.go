// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin_test

import (
	"context"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/smtp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFederatedBlocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })

	// user 2 (fixture password "password") gets a linked external identity
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "ext-2", UserID: 2, LoginSourceID: 1}))
	// an OAuth2-type user with a password set (secret-scan:fixture)
	oauthUser := &user_model.User{Name: "fedoauth", Email: "fedoauth@example.com", LoginType: auth_model.OAuth2, LoginSource: 1, LoginName: "fed", Passwd: "password", Type: user_model.UserTypeIndividual}
	require.NoError(t, user_model.CreateUser(ctx, oauthUser, &user_model.Meta{}))
	_, err := db.GetEngine(ctx).ID(oauthUser.ID).Cols("login_type", "login_source").Update(&user_model.User{LoginType: auth_model.OAuth2, LoginSource: 1})
	require.NoError(t, err)

	for _, name := range []string{"user2", "fedoauth"} {
		_, _, err := auth_service.UserSignIn(ctx, name, "password")
		require.Error(t, err, name)
		assert.ErrorIs(t, err, util.ErrInvalidArgument, name)
		assert.NotErrorIs(t, err, smtp.ErrUnsupportedLoginType, name)
	}
	has, err := db.GetEngine(ctx).Where("user_id = ?", 2).Exist(new(slithub_signin_model.SigninLock))
	require.NoError(t, err)
	assert.False(t, has, "nothing is counted")

	_, _, err = auth_service.UserSignIn(ctx, "user4", "password")
	assert.NoError(t, err, "a plain user is not refused")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthFederatedPasswordBlock, Value: false}})
	u, _, err := auth_service.UserSignIn(ctx, "user2", "password")
	require.NoError(t, err)
	assert.EqualValues(t, 2, u.ID)
	_, _, err = auth_service.UserSignIn(ctx, "fedoauth", "password")
	assert.Error(t, err)
	assert.NotErrorIs(t, err, util.ErrInvalidArgument, "the upstream error comes back")

	// a directory name that matches no account goes through the source loop and is refused there too
	auth_model.RegisterTypeConfig(dirSourceType, &dirSource{})
	require.NoError(t, db.Insert(ctx, &auth_model.Source{Type: dirSourceType, Name: "dir", IsActive: true, Cfg: &dirSource{}}))
	u, _, err = auth_service.UserSignIn(ctx, "dirname", "password")
	require.NoError(t, err, "toggle off: the directory name signs in")
	assert.EqualValues(t, 2, u.ID)
	registry.Replace(nil)
	u, _, err = auth_service.UserSignIn(ctx, "dirname", "password")
	assert.Error(t, err)
	assert.Nil(t, u)

	// idp_only.password holds on the source loop too: user 2 as a SCIM managed account, the federated block off
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 2, ExternalID: "x21a", UserName: "user2"}))
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthFederatedPasswordBlock, Value: false},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyIdPOnlyPassword, Value: true},
	})
	u, _, err = auth_service.UserSignIn(ctx, "dirname", "password")
	assert.Error(t, err)
	assert.Nil(t, u)
}

// dirSource knows user 2 under the name "dirname".
type dirSource struct{ auth_model.ConfigBase }

const dirSourceType auth_model.Type = 100

func (*dirSource) FromDB([]byte) error   { return nil }
func (*dirSource) ToDB() ([]byte, error) { return []byte("{}"), nil }

func (*dirSource) Authenticate(ctx context.Context, _ *user_model.User, login, _ string) (*user_model.User, error) {
	if login != "dirname" {
		return nil, user_model.ErrUserNotExist{Name: login}
	}
	return user_model.GetUserByID(ctx, 2)
}
