// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag_test

import (
	"context"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setAdmin(t *testing.T, id int64, admin bool) {
	t.Helper()
	adminflagtest.SetCols(t, id, &user_model.User{IsAdmin: admin}, "is_admin")
}

// TestRefuseLastAdmin (X17f 4.1): who may be removed, for every line of the table and every committed state.
func TestRefuseLastAdmin(t *testing.T) {
	check := func(t *testing.T, u *user_model.User, refused bool, what string) {
		t.Helper()
		if err := adminflag.RefuseLastAdmin(t.Context(), u); refused {
			adminflagtest.Refused(t, err, u.ID, what)
		} else {
			assert.NoError(t, err, what)
		}
	}

	t.Run("administrators", func(t *testing.T) {
		adminflagtest.Reset(t)
		r := adminflagtest.Account(t, "regular", true)
		check(t, r, true, "R alone")
		s := adminflagtest.Setup(t)
		check(t, r, true, "R beside S")
		check(t, s, false, "S beside R")
		other := adminflagtest.Account(t, "other_admin", true)
		check(t, r, false, "R1 beside R2, which is named like a setup account")
		check(t, other, false, "R2 beside R1")
		setAdmin(t, other.ID, false)
		check(t, r, true, "R after R2 lost the flag")
		check(t, other, false, "an account without the flag, loaded with it")

		bot := &user_model.User{Name: "x17f-bot", LowerName: "x17f-bot", Email: "x17f-bot@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true, IsAdmin: true}
		require.NoError(t, db.Insert(t.Context(), bot))
		check(t, r, true, "R beside S and a bot administrator")
		check(t, bot, false, "a bot administrator")

		stale := *r
		stale.IsAdmin = false
		check(t, &stale, true, "R, loaded without the flag")
		setAdmin(t, r.ID, false)
		check(t, r, false, "R without the flag, loaded with it")
		check(t, s, true, "S alone")
	})

	t.Run("setup row", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
		check(t, r, true, "with an unused code")
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_recovery_model.Code))
		require.NoError(t, err)
		check(t, r, true, "without a code")
		adminflagtest.SetCols(t, s.ID, &user_model.User{Name: "renamed", LowerName: "renamed"}, "name", "lower_name")
		check(t, r, true, "with a renamed setup account")
		_, err = db.GetEngine(t.Context()).Where("1=1").Cols("user_id").Update(&slithub_recovery_model.Setup{UserID: 0})
		require.NoError(t, err)
		check(t, r, false, "with user_id 0 every administrator is a regular one")
		_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_recovery_model.Setup))
		require.NoError(t, err)
		check(t, r, false, "without a setup row")
	})

	t.Run("committed to deletion", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, rp, s := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "leaving", true), adminflagtest.Setup(t)
		for _, c := range []struct {
			state, hold string
			blocked     bool
			inactive    bool
			purge       bool
			counts      bool // the other administrator still counts as the remaining one
		}{
			{state: pending, hold: held, blocked: true},
			{state: pending, hold: independent, blocked: true},
			{state: pending, hold: ended},
			{state: running, hold: held, blocked: true},
			{state: running, hold: unknown},
			{state: failed, hold: held, blocked: true},
			{state: failed, hold: unknown, blocked: true},
			{state: cancelled, hold: unknown, blocked: true},
			{purge: true},
			{purge: true, state: failed, hold: ended},
			{state: failed, hold: ended, counts: true},
			{state: failed, hold: held, counts: true},
			{state: failed, hold: independent, blocked: true, counts: true},
			{state: cancelled, hold: ended, counts: true},
			{state: cancelled, hold: ended, blocked: true, counts: true},
			{blocked: true, counts: true},
			{inactive: true, counts: true},
			{counts: true},
		} {
			for _, bean := range []any{new(slithub_erasure_model.Request), new(slithub_erasure_model.PurgeHold)} {
				_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
				require.NoError(t, err)
			}
			adminflagtest.SetCols(t, rp.ID, &user_model.User{ProhibitLogin: c.blocked, IsActive: !c.inactive}, "prohibit_login", "is_active")
			if c.state != "" {
				require.NoError(t, slithub_erasure_model.Insert(t.Context(), &slithub_erasure_model.Request{
					Kind: slithub_erasure_model.KindDelete, SubjectType: slithub_erasure_model.SubjectUser, UserID: rp.ID, State: c.state, LoginHold: c.hold,
				}))
			}
			if c.purge {
				require.NoError(t, slithub_erasure_model.HoldPurge(t.Context(), rp.ID))
			}
			what := "state " + c.state + ", hold " + c.hold
			check(t, r, !c.counts, what)
			check(t, rp, false, what+": the leaving one, with R left")
			check(t, s, false, what+": the setup account, with R left")
		}
	})

	t.Run("read error", func(t *testing.T) {
		adminflagtest.Reset(t)
		r := adminflagtest.Account(t, "regular", true)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := adminflag.RefuseLastAdmin(ctx, r)
		require.Error(t, err)
		assert.False(t, user_model.IsErrDeleteLastAdminUser(err), "%v", err)
		require.Error(t, adminflag.Lock(t.Context()), "outside a transaction")
	})
}

// TestApplyFreshState (X17f 4.2): a promotion or demotion is decided by the committed flag and source.
func TestApplyFreshState(t *testing.T) {
	t.Run("two callers with one stale account", func(t *testing.T) {
		adminflagtest.Reset(t)
		adminflagtest.Account(t, "regular", true)
		first := adminflagtest.Account(t, "second", true)
		second := *first
		require.NoError(t, adminflagtest.Demote(t.Context(), first))
		require.NoError(t, adminflagtest.Demote(t.Context(), &second), "nothing is left to change")
		assert.False(t, second.IsAdmin)
		assert.False(t, adminflagtest.Reload(t, first.ID).IsAdmin)
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})

		again := second
		require.NoError(t, adminflagtest.Promote(t.Context(), &second))
		require.NoError(t, adminflagtest.Promote(t.Context(), &again))
		assert.True(t, adminflagtest.Reload(t, first.ID).IsAdmin)
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user_promote": 1, "user:status:admin": 2})
	})

	t.Run("a stale false flag does not hide a demotion", func(t *testing.T) {
		adminflagtest.Reset(t)
		adminflagtest.Account(t, "regular", true)
		u := adminflagtest.Account(t, "second", false)
		setAdmin(t, u.ID, true) // promoted after u was loaded
		require.NoError(t, adminflagtest.Demote(t.Context(), u))
		assert.False(t, adminflagtest.Reload(t, u.ID).IsAdmin)
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	t.Run("the last one", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
		before := adminflagtest.Read(t, r.ID)
		adminflagtest.Refused(t, adminflagtest.Demote(t.Context(), r), r.ID, "a manual demotion")
		adminflagtest.Unchanged(t, r.ID, before, "a refused demotion")

		require.NoError(t, user_service.UpdateUser(t.Context(), r, &user_service.UpdateOptions{
			IsAdmin: user_service.UpdateOptionFieldFromSync(false), FullName: optional.Some("From the directory"),
		}))
		got := adminflagtest.Reload(t, r.ID)
		assert.True(t, got.IsAdmin, "the sync skips the demotion")
		assert.Equal(t, "From the directory", got.FullName, "the sync saves the rest")
		adminflagtest.Events(t, nil)

		require.NoError(t, adminflagtest.Demote(t.Context(), s), "the setup account beside a regular administrator")
		setAdmin(t, r.ID, false)
		setAdmin(t, s.ID, true)
		adminflagtest.Refused(t, adminflagtest.Demote(t.Context(), adminflagtest.Reload(t, s.ID)), s.ID, "the demotion of the setup account alone")
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	t.Run("the fresh source decides", func(t *testing.T) {
		adminflagtest.Reset(t)
		r := adminflagtest.Account(t, "regular", true)
		source := adminflagtest.DirectorySource(t, "x17f-ldap")
		adminflagtest.SetCols(t, r.ID, &user_model.User{LoginType: auth_model.LDAP, LoginSource: source}, "login_type", "login_source") // after r was loaded
		err := adminflagtest.Demote(t.Context(), r)
		require.ErrorIs(t, err, util.ErrPermissionDenied, "the provider rule comes before the last-administrator rule")
		assert.False(t, user_model.IsErrDeleteLastAdminUser(err))

		u := adminflagtest.Account(t, "second", true)
		u.LoginSource = source // the directory was removed from the account after it was loaded
		require.NoError(t, adminflagtest.Demote(t.Context(), u))
		assert.False(t, adminflagtest.Reload(t, u.ID).IsAdmin)
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})
}

// TestLastAdminContest (X17f 4.2, 4.3): whatever removes both of the last two regular administrators at once, exactly
// one is removed and the other one keeps everything.
func TestLastAdminContest(t *testing.T) {
	for _, first := range adminflagtest.Removals {
		for _, second := range adminflagtest.Removals {
			t.Run(first.Name+" and "+second.Name, func(t *testing.T) {
				adminflagtest.Reset(t)
				admins := []*user_model.User{adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)}
				adminflagtest.Setup(t)
				var calls []func() error
				var before []adminflagtest.State
				for i, r := range []adminflagtest.Removal{first, second} {
					u := admins[i]
					if r.Own {
						adminflagtest.Own(t, u)
						u = adminflagtest.Reload(t, u.ID)
					}
					before = append(before, adminflagtest.Read(t, u.ID))
					call := func() error { return r.Call(t.Context(), u) }
					if r.Tx {
						calls = append(calls, func() error { return adminflagtest.Retry(t.Context(), u.ID, call) })
					} else {
						calls = append(calls, call)
					}
				}
				errs := adminflagtest.Together(t, calls...)

				var removed []int
				for i, u := range admins {
					if adminflagtest.Gone(t, u.ID) || !adminflagtest.Reload(t, u.ID).IsAdmin {
						removed = append(removed, i)
					}
				}
				require.Len(t, removed, 1, "exactly one administrator is removed: %v", errs)
				won, lost := removed[0], 1-removed[0]
				winner, loser := first, second
				if won == 1 {
					winner, loser = second, first
				}
				require.NoError(t, errs[won], winner.Name)
				if loser.Skip {
					require.NoError(t, errs[lost], "the sync skips the demotion")
				} else {
					adminflagtest.Refused(t, errs[lost], admins[lost].ID, loser.Name)
				}
				adminflagtest.Unchanged(t, admins[lost].ID, before[lost], "a refused "+loser.Name)
				if !adminflagtest.Gone(t, admins[won].ID) {
					adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
				} else {
					adminflagtest.Events(t, map[string]int64{"user:delete": 1})
				}
			})
		}
	}
}

// TestLockWaits (X17f 2): every change that can take away an administrator waits for the lock, also when its target
// is no administrator and there is no setup row.
func TestLockWaits(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs a database with advisory locks (build/slice.ps1 test-db -Pg)")
	}
	adminflagtest.Reset(t)
	adminflagtest.Account(t, "regular", true)
	admin, plain, gone := adminflagtest.Account(t, "second", true), adminflagtest.Account(t, "plain", false), adminflagtest.Account(t, "gone", false)
	for _, c := range []struct {
		name string
		call func() error
	}{
		{"the demotion of an administrator", func() error { return adminflagtest.Demote(t.Context(), admin) }},
		{"the repeated demotion", func() error { return adminflagtest.Demote(t.Context(), admin) }},
		{"a promotion", func() error { return adminflagtest.Promote(t.Context(), plain) }},
		{"a change of the sign-in", func() error {
			return user_service.UpdateAuth(t.Context(), plain, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)})
		}},
		{"the deletion of an account without the flag", func() error { return user_service.DeleteUser(t.Context(), gone, false) }},
	} {
		require.NoError(t, adminflagtest.Behind(t, nil, c.call), c.name)
	}
	assert.False(t, adminflagtest.Reload(t, admin.ID).IsAdmin)
	assert.True(t, adminflagtest.Reload(t, plain.ID).IsAdmin)
	assert.True(t, adminflagtest.Gone(t, gone.ID))
}
