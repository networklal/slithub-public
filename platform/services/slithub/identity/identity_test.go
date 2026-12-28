// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package identity

import (
	"context"
	"errors"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_identity_model "gitea.dev/models/slithub/identity"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_setting "gitea.dev/services/slithub/setting"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_setting_model.Setting), new(slithub_identity_model.PendingSignup), new(slithub_identity_model.GitSession)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func events(t *testing.T, action audit_model.Action) int {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return int(n)
}

func load(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func setCap(t *testing.T, n int64) {
	require.NoError(t, slithub_setting.SetMany(t.Context(), load(t, 1), slithub_setting.ScopeInstance(), map[string]any{registry.KeySignupUserCap: n}))
}

func TestOverCap(t *testing.T) {
	prepare(t)
	assert.False(t, OverCap(t.Context()), "no cap")
	assert.Nil(t, Overwrites(t.Context()))
	setCap(t, 1)
	assert.True(t, OverCap(t.Context()))
	o := Overwrites(t.Context())
	require.NotNil(t, o)
	assert.False(t, o.IsActive.Value())
	setCap(t, 1000000)
	assert.False(t, OverCap(t.Context()))
}

func deactivate(t *testing.T, id int64) {
	require.NoError(t, user_model.UpdateUserCols(t.Context(), &user_model.User{ID: id, IsActive: false}, "is_active"))
}

func TestCapRemovalApprovesPending(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := load(t, 1)
	held, deactivated, unconfirmed := int64(2), int64(4), int64(5)
	for _, id := range []int64{held, deactivated, unconfirmed} {
		deactivate(t, id)
	}
	require.NoError(t, slithub_identity_model.HoldSignup(ctx, held))

	setCap(t, 5)
	setCap(t, 3) // lowering to another value above 0 approves nobody
	assert.False(t, load(t, held).IsActive)

	require.NoError(t, SaveSettings(ctx, admin, SettingsInput{RememberMe: true, GitTwofactor: false}))
	assert.True(t, load(t, held).IsActive)
	assert.False(t, load(t, deactivated).IsActive)
	assert.False(t, load(t, unconfirmed).IsActive)
	assert.False(t, hasRow(t, "slithub_pending_signup", "user_id", held))
	assert.Equal(t, 1, events(t, ActionUserApprove))
	assert.Equal(t, registry.SourceDefault, registry.Resolve(registry.KeySignupUserCap, instance).Source)

	// saving an empty field again changes nothing
	require.NoError(t, SaveSettings(ctx, admin, SettingsInput{RememberMe: true}))
	assert.Equal(t, 1, events(t, ActionUserApprove))
}

func TestSaveSettingsNonAdmin(t *testing.T) {
	prepare(t)
	err := SaveSettings(t.Context(), load(t, 2), SettingsInput{RememberMe: false})
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	assert.True(t, RememberAllowed())
}

func TestSetSiteAdmin(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	cli := user_model.NewCliUser()
	u := load(t, 2)
	require.NoError(t, SetSiteAdmin(ctx, cli, u, true))
	assert.True(t, load(t, 2).IsAdmin)
	assert.Equal(t, 1, events(t, ActionUserPromote))
	require.NoError(t, SetSiteAdmin(ctx, cli, load(t, 2), true)) // no change, no event
	assert.Equal(t, 1, events(t, ActionUserPromote))
	require.NoError(t, SetSiteAdmin(ctx, cli, load(t, 2), false))
	assert.Equal(t, 1, events(t, ActionUserDemote))

	err := SetSiteAdmin(ctx, load(t, 4), load(t, 5), true)
	assert.True(t, errors.Is(err, util.ErrPermissionDenied), "a regular doer is refused")

	bot := load(t, 5)
	bot.Type = user_model.UserTypeBot
	assert.ErrorIs(t, SetSiteAdmin(ctx, cli, bot, true), user_model.ErrBotCanNotBeAdmin)

	// demote every other administrator, then the last one is refused
	var admins []*user_model.User
	require.NoError(t, db.GetEngine(ctx).Where("is_admin = ? AND type = ?", true, user_model.UserTypeIndividual).Find(&admins))
	for _, a := range admins[1:] {
		require.NoError(t, user_model.UpdateUserCols(ctx, &user_model.User{ID: a.ID, IsAdmin: false}, "is_admin"))
	}
	err = SetSiteAdmin(ctx, cli, load(t, admins[0].ID), false)
	assert.True(t, user_model.IsErrDeleteLastAdminUser(err))
}

func TestRefuseGitSession(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	key := &asymkey_model.PublicKey{Type: asymkey_model.KeyTypeUser}
	withTOTP, without := load(t, 24), load(t, 2)

	need, err := NeedsGitSession(ctx, key, withTOTP)
	require.NoError(t, err)
	assert.False(t, need, "switch off")

	require.NoError(t, slithub_setting.SetMany(ctx, load(t, 1), slithub_setting.ScopeInstance(), map[string]any{registry.KeySessionGitTwofactorRequired: true}))
	need, err = NeedsGitSession(ctx, key, without)
	require.NoError(t, err)
	assert.False(t, need, "no TOTP")
	need, _ = NeedsGitSession(ctx, &asymkey_model.PublicKey{Type: asymkey_model.KeyTypeDeploy}, withTOTP)
	assert.False(t, need, "deploy key")
	need, _ = NeedsGitSession(ctx, key, withTOTP)
	assert.True(t, need, "no session")

	require.NoError(t, slithub_identity_model.TouchGitSession(ctx, withTOTP.ID))
	need, _ = NeedsGitSession(ctx, key, withTOTP)
	assert.False(t, need, "fresh")

	_, err = db.GetEngine(ctx).Exec("UPDATE slithub_git_session SET verified_unix = ? WHERE user_id = ?", int64(timeutil.TimeStampNow())-3600, withTOTP.ID)
	require.NoError(t, err)
	need, _ = NeedsGitSession(ctx, key, withTOTP)
	assert.True(t, need, "lapsed")
}

func TestVerifyGitSessionNotEnrolled(t *testing.T) {
	prepare(t)
	err := VerifyGitSession(t.Context(), load(t, 2), "123456")
	assert.ErrorContains(t, err, "passcode: rule enrolled")
}

func hasRow(t *testing.T, table, col string, id int64) bool {
	ok, err := db.GetEngine(t.Context()).Table(table).Where(col+" = ?", id).Exist()
	require.NoError(t, err)
	return ok
}

// TestSetSiteAdminActor (X17f 4.2): the role is changed only by an administrator who still may act after the wait for
// the administrator lock, or by the shell user.
func TestSetSiteAdminActor(t *testing.T) {
	ctx := t.Context()
	// start makes two administrators and a target that has the opposite of the wished flag
	start := func(t *testing.T, admin bool) (doer, u *user_model.User) {
		t.Helper()
		adminflagtest.Reset(t)
		doer = adminflagtest.Account(t, "doer", true)
		adminflagtest.Account(t, "spare", true)
		return doer, adminflagtest.Account(t, "target", !admin)
	}
	names := map[bool]string{true: "promotion", false: "demotion"}

	for _, end := range []struct {
		name    string
		change  func(ctx context.Context, doer *user_model.User) error
		demotes int
	}{
		{"demoted", adminflagtest.Demote, 1},
		{"blocked", func(ctx context.Context, doer *user_model.User) error {
			return user_service.UpdateAuth(ctx, doer, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)})
		}, 0},
		{"made inactive", adminflagtest.Deactivate, 0},
		{"deleted", func(ctx context.Context, doer *user_model.User) error { return user_service.DeleteUser(ctx, doer, true) }, 0},
	} {
		for admin, name := range names {
			t.Run(name+", the actor is "+end.name, func(t *testing.T) {
				doer, u := start(t, admin)
				before, committed := adminflagtest.Read(t, u.ID), adminflagtest.Copy(doer)
				err := adminflagtest.Behind(t, func(ctx context.Context) error { return end.change(ctx, committed) },
					func() error { return SetSiteAdmin(ctx, doer, u, admin) })
				require.ErrorIs(t, err, util.ErrPermissionDenied)
				adminflagtest.Unchanged(t, u.ID, before, "a refused "+name)
				assert.Equal(t, 0, events(t, ActionUserPromote))
				assert.Equal(t, end.demotes, events(t, ActionUserDemote))
			})
		}
	}

	for _, shell := range []bool{false, true} {
		for admin, name := range names {
			what := name + " by a fresh administrator"
			if shell {
				what = name + " by the shell user"
			}
			t.Run(what, func(t *testing.T) {
				doer, u := start(t, admin)
				if shell {
					doer = user_model.NewCliUser()
					require.Equal(t, user_model.CliUserID, doer.ID)
				}
				require.NoError(t, adminflagtest.Behind(t, nil, func() error { return SetSiteAdmin(ctx, doer, u, admin) }))
				assert.Equal(t, admin, load(t, u.ID).IsAdmin)
				action := ActionUserDemote
				if admin {
					action = ActionUserPromote
				}
				list := adminflagtest.EventsOf(t, action)
				require.Len(t, list, 1)
				assert.Equal(t, doer.ID, list[0].ActorID)
				assert.Equal(t, u.ID, list[0].ScopeID)
				assert.Equal(t, 1, events(t, ActionUserPromote)+events(t, ActionUserDemote))
			})
		}
	}

	t.Run("the own account", func(t *testing.T) {
		doer, _ := start(t, true)
		old := adminflagtest.Copy(doer)
		require.NoError(t, SetSiteAdmin(ctx, doer, load(t, doer.ID), false))
		assert.False(t, load(t, doer.ID).IsAdmin)
		require.True(t, old.IsAdmin)
		assert.ErrorIs(t, SetSiteAdmin(ctx, old, adminflagtest.Copy(old), false), util.ErrPermissionDenied)
		assert.Equal(t, 1, events(t, ActionUserDemote))
	})

	for admin, name := range names {
		t.Run(name+" without its event", func(t *testing.T) {
			doer, u := start(t, admin)
			before := adminflagtest.Read(t, u.ID)
			repair := adminflagtest.BreakAudit(t)
			err := SetSiteAdmin(ctx, doer, u, admin)
			repair()
			require.Error(t, err)
			adminflagtest.Unchanged(t, u.ID, before, "a "+name+" without its event")
		})
	}
}
