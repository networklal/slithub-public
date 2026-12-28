// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package identity

import (
	"errors"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRememberDeletedBotAndGhost(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	bot := &user_model.User{ID: 9001, Name: "botx", Email: "BotX@Example.com", Type: user_model.UserTypeBot}
	human := &user_model.User{ID: 9002, Name: "humanx", Email: "humanx@example.com", Type: user_model.UserTypeIndividual}
	require.NoError(t, RememberDeletedBot(ctx, bot))
	require.NoError(t, RememberDeletedBot(ctx, bot)) // stored addresses are skipped
	require.NoError(t, RememberDeletedBot(ctx, human))

	notExist := user_model.ErrUserNotExist{Name: "x"}
	g, err := GhostForEmail(ctx, "botx@example.com", nil, notExist)
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, g.ID)
	_, err = GhostForEmail(ctx, "humanx@example.com", nil, notExist)
	assert.True(t, user_model.IsErrUserNotExist(err))
	other := errors.New("db down")
	_, err = GhostForEmail(ctx, "botx@example.com", nil, other)
	assert.Equal(t, other, err)
}

func insertSource(t *testing.T, typ auth_model.Type, name, cfg string) int64 {
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, two_factor_policy, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, '', ?, 0, 0)",
		int(typ), name, true, false, cfg)
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(t.Context()).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

func TestCheckAdminChange(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	filtered := insertSource(t, auth_model.LDAP, "ldap-f", `{"AdminFilter":"(uid=admin)"}`)
	plain := insertSource(t, auth_model.LDAP, "ldap-p", `{"AdminFilter":""}`)
	oauth := insertSource(t, auth_model.OAuth2, "oidc-g", `{"AdminGroup":"admins"}`)

	err := CheckAdminChange(ctx, &user_model.User{Name: "a", LoginSource: filtered}, true, false)
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	assert.ErrorContains(t, err, "admin: rule provider_controlled: administrator rights of a are set by sign-in source ldap-f")
	assert.NoError(t, CheckAdminChange(ctx, &user_model.User{Name: "a", LoginSource: plain}, true, false))
	assert.True(t, errors.Is(CheckAdminChange(ctx, &user_model.User{Name: "a", LoginSource: oauth}, true, false), util.ErrPermissionDenied))
	assert.NoError(t, CheckAdminChange(ctx, &user_model.User{Name: "a"}, true, false))
	assert.NoError(t, CheckAdminChange(ctx, &user_model.User{Name: "a", LoginSource: filtered}, true, true))
	assert.NoError(t, CheckAdminChange(ctx, &user_model.User{Name: "a", LoginSource: filtered, IsAdmin: true}, true, false))
}

func TestEndHold(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, HoldSignup(ctx, 9003))
	u := &user_model.User{ID: 9003, IsActive: false}
	require.NoError(t, EndHold(ctx, u, false))
	assert.True(t, hasRow(t, "slithub_pending_signup", "user_id", 9003))
	require.NoError(t, EndHold(ctx, u, true))
	assert.False(t, hasRow(t, "slithub_pending_signup", "user_id", 9003))
}

func hasRow(t *testing.T, table, col string, id int64) bool {
	ok, err := db.GetEngine(t.Context()).Table(table).Where(col+" = ?", id).Exist()
	require.NoError(t, err)
	return ok
}
