// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/bindcred"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLinkableUserByEmail(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u, err := slithub_directory_model.LinkableUserByEmail(ctx, "User2@Example.com")
	require.NoError(t, err)
	assert.Equal(t, int64(2), u.ID, "activated primary")
	u, err = slithub_directory_model.LinkableUserByEmail(ctx, "user1-2@example.com")
	require.NoError(t, err)
	assert.Equal(t, int64(1), u.ID, "activated secondary")
	_, err = slithub_directory_model.LinkableUserByEmail(ctx, "user9@example.com")
	assert.True(t, user_model.IsErrUserNotExist(err), "unconfirmed primary")
	_, err = slithub_directory_model.LinkableUserByEmail(ctx, "user2-2@example.com")
	assert.True(t, user_model.IsErrUserNotExist(err), "unconfirmed secondary")

	assert.True(t, slithub_directory_model.EmailActivated(ctx, 2, "user2@example.com"))
	assert.False(t, slithub_directory_model.EmailActivated(ctx, 9, "user9@example.com"))
}

func TestBindCredential(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "directory-test-key")()
	ctx := t.Context()
	dnEnc, err := bindcred.Seal("cn=svc,dc=corp")
	require.NoError(t, err)
	pwEnc, err := secret.EncryptSecret(setting.SecretKey, "pw-1")
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, cfg) VALUES (?, ?, ?, ?)",
		auth.LDAP, "s17-ldap", true, `{"BindDNEncrypt":"`+dnEnc+`","BindPasswordEncrypt":"`+pwEnc+`"}`)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, cfg) VALUES (?, ?, ?, ?)",
		auth.OAuth2, "s17-oauth", true, `{}`)
	require.NoError(t, err)

	var ids []int64
	require.NoError(t, db.GetEngine(ctx).Table("login_source").Cols("id").Where("name LIKE 's17-%'").Asc("name").Find(&ids))
	require.Len(t, ids, 2)
	dn, pw, ok, err := slithub_directory_model.BindCredential(ctx, ids[0])
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "cn=svc,dc=corp", dn)
	assert.Equal(t, "pw-1", pw)
	_, _, ok, err = slithub_directory_model.BindCredential(ctx, ids[1])
	require.NoError(t, err)
	assert.False(t, ok, "OAuth2 row")

	o, err := slithub_directory_model.GetOptions(ctx, ids[1])
	require.NoError(t, err)
	assert.True(t, o.SigninEnabled)
	assert.False(t, o.AutoRegister)
}

func TestCreatedMeanwhile(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	failed := user_model.ErrUserAlreadyExist{Name: "user2"}
	assert.Nil(t, slithub_directory_model.CreatedMeanwhile(ctx, nil, "user2", 0), "no create error")
	assert.Nil(t, slithub_directory_model.CreatedMeanwhile(ctx, failed, "no-such-user", 0), "no account")
	assert.Nil(t, slithub_directory_model.CreatedMeanwhile(ctx, failed, "user2", 77), "account of another source")
	u := slithub_directory_model.CreatedMeanwhile(ctx, failed, "user2", 0)
	require.NotNil(t, u, "account of the same source")
	assert.Equal(t, int64(2), u.ID)
}
