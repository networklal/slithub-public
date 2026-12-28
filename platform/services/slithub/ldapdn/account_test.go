// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn_test

import (
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/slithub/ldapdn"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSource = 9350

func newAccount(t *testing.T, name string, source int64, loginName, mail string) *user_model.User {
	t.Helper()
	// secret-scan:fixture test-only value
	u := &user_model.User{Name: name, LowerName: name, Email: mail, LoginSource: source, LoginName: loginName, Passwd: "x"}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	return u
}

// yes accepts every e-mail match (the gate of contract X12a 4.7 is tested in TestBindAccountMailNeedsStaleDN).
func yes(string) bool { return true }

func reload(t *testing.T, id int64) *user_model.User {
	t.Helper()
	u, err := user_model.GetUserByID(t.Context(), id)
	require.NoError(t, err)
	return u
}

func TestFindBound(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a := newAccount(t, "fb-a", testSource, "CN=fb-a,dc=x,dc=y", "fb-a@example.com")
	newAccount(t, "fb-other", testSource+1, "cn=fb-b,dc=x,dc=y", "fb-b@example.com")
	newAccount(t, "fb-local", 0, "", "fb-local@example.com")

	u, err := ldapdn.FindBound(ctx, testSource, "cn=fb-a,dc=x,dc=y", "", yes)
	require.NoError(t, err)
	require.NotNil(t, u, "by DN")
	assert.Equal(t, a.ID, u.ID)

	u, err = ldapdn.FindBound(ctx, testSource, "cn=moved,dc=x,dc=y", "FB-A@example.com", yes)
	require.NoError(t, err)
	require.NotNil(t, u, "by e-mail")
	assert.Equal(t, a.ID, u.ID)

	for _, m := range []string{"fb-b@example.com", "fb-local@example.com"} {
		u, err = ldapdn.FindBound(ctx, testSource, "", m, yes)
		require.NoError(t, err)
		assert.Nil(t, u, "another source or a local account is not matched: %s", m)
	}

	newAccount(t, "fb-twin1", testSource, "cn=twin,dc=x,dc=y", "twin1@example.com")
	newAccount(t, "fb-twin2", testSource, "CN=twin,dc=x,dc=y", "twin2@example.com")
	u, err = ldapdn.FindBound(ctx, testSource, "cn=twin,dc=x,dc=y", "", yes)
	require.NoError(t, err)
	assert.Nil(t, u, "two matches give none")
}

func TestSwitchPrimaryEmail(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u := newAccount(t, "sp-a", testSource, "cn=sp-a,dc=x", "sp-a@example.com")
	newAccount(t, "sp-b", testSource, "cn=sp-b,dc=x", "sp-b@example.com")

	require.NoError(t, ldapdn.SwitchPrimaryEmail(ctx, u, "sp-a.new@example.com"))
	assert.Equal(t, "sp-a.new@example.com", reload(t, u.ID).Email)
	old, err := user_model.GetEmailAddressOfUser(ctx, "sp-a@example.com", u.ID)
	require.NoError(t, err)
	assert.False(t, old.IsPrimary)
	assert.True(t, old.IsActivated, "old kept as activated secondary")

	require.NoError(t, ldapdn.SwitchPrimaryEmail(ctx, u, "sp-a@example.com"))
	assert.Equal(t, "sp-a@example.com", reload(t, u.ID).Email, "existing secondary promoted")
	prev, err := user_model.GetEmailAddressOfUser(ctx, "sp-a.new@example.com", u.ID)
	require.NoError(t, err)
	assert.False(t, prev.IsPrimary)

	err = ldapdn.SwitchPrimaryEmail(ctx, u, "sp-b@example.com")
	assert.True(t, user_model.IsErrEmailAlreadyUsed(err), "address of another user refused")
	assert.Equal(t, "sp-a@example.com", reload(t, u.ID).Email)
}

func TestRebindDN(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u := newAccount(t, "rb-a", testSource, "rb-a", "rb-a@example.com")

	require.NoError(t, ldapdn.RebindDN(ctx, u, "cn=rb-a,dc=x"))
	assert.Equal(t, "cn=rb-a,dc=x", reload(t, u.ID).LoginName)

	_, err := db.GetEngine(ctx).ID(u.ID).Cols("updated_unix").NoAutoTime().Update(&user_model.User{UpdatedUnix: 1})
	require.NoError(t, err)
	require.NoError(t, ldapdn.RebindDN(ctx, u, "CN=rb-a,DC=x"))
	require.NoError(t, ldapdn.RebindDN(ctx, u, ""))
	after := reload(t, u.ID)
	assert.Equal(t, "cn=rb-a,dc=x", after.LoginName)
	assert.EqualValues(t, 1, after.UpdatedUnix, "no write")
}

func TestBindAccount(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()

	// branch u == nil: stale DN, found by the directory e-mail
	// the account was renamed from the directory user name, so a redirect ba-c -> ba-moved exists; it is dropped
	stale := newAccount(t, "ba-moved", testSource, "uid=ba-c,ou=old,dc=x", "ba-c@example.com")
	require.NoError(t, user_model.NewUserRedirect(ctx, stale.ID, "ba-c", "ba-moved"))
	got, err := ldapdn.BindAccount(ctx, nil, testSource, "cn=ba-c,ou=devs,dc=x", "ba-c@example.com", "ba-c", yes)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, stale.ID, got.ID)
	assert.Equal(t, "cn=ba-c,ou=devs,dc=x", reload(t, stale.ID).LoginName)
	_, err = user_model.LookupUserRedirect(ctx, "ba-c")
	assert.True(t, user_model.IsErrUserRedirectNotExist(err), "the redirect from the directory user name is dropped")

	// found by DN with a new directory e-mail: the e-mail switches, the old one stays an activated secondary
	got, err = ldapdn.BindAccount(ctx, nil, testSource, "cn=ba-c,ou=devs,dc=x", "ba-c.new@example.com", "", yes)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "ba-c.new@example.com", reload(t, stale.ID).Email)
	old, err := user_model.GetEmailAddressOfUser(ctx, "ba-c@example.com", stale.ID)
	require.NoError(t, err)
	assert.True(t, old.IsActivated)
	assert.False(t, old.IsPrimary)

	// no match and two matches
	got, err = ldapdn.BindAccount(ctx, nil, testSource, "cn=nobody,dc=x", "nobody@example.com", "", yes)
	require.NoError(t, err)
	assert.Nil(t, got)
	newAccount(t, "ba-t1", testSource, "cn=ba-t,dc=x", "ba-t1@example.com")
	newAccount(t, "ba-t2", testSource, "cn=BA-T,dc=x", "ba-t2@example.com")
	got, err = ldapdn.BindAccount(ctx, nil, testSource, "cn=ba-t,dc=x", "", "", yes)
	require.NoError(t, err)
	assert.Nil(t, got)

	// branch u != nil: a pre-S35 login name is re-bound, the e-mail stays
	pre := newAccount(t, "ba-pre", testSource, "ba-pre", "ba-pre@example.com")
	got, err = ldapdn.BindAccount(ctx, pre, testSource, "cn=ba-pre,dc=x", "ba-pre.dir@example.com", "", yes)
	require.NoError(t, err)
	assert.Same(t, pre, got)
	r := reload(t, pre.ID)
	assert.Equal(t, "cn=ba-pre,dc=x", r.LoginName)
	assert.Equal(t, "ba-pre@example.com", r.Email)

	// a DN in other letter case is not rewritten
	got, err = ldapdn.BindAccount(ctx, r, testSource, "CN=BA-PRE,DC=X", "", "", yes)
	require.NoError(t, err)
	assert.Same(t, r, got)
	assert.Equal(t, "cn=ba-pre,dc=x", reload(t, pre.ID).LoginName)
}

// TestBindAccountLocked: branch (i) refuses a locked account it finds by DN or e-mail and leaves it unchanged; an
// ended lock or auth.lockout_attempts 0 lets it through (BR-IAM-01-033, SEC-S35a).
func TestBindAccountLocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	setAttempts := func(n int64) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthLockoutAttempts, Value: n}})
	}
	t.Cleanup(func() { registry.Replace(nil) })
	setAttempts(5)
	u := newAccount(t, "bl-locked", testSource, "cn=bl-locked,dc=x", "bl-locked@example.com")
	require.NoError(t, db.Insert(ctx, &slithub_signin_model.SigninLock{UserID: u.ID, LockedUntilUnix: timeutil.TimeStampNow() + 600}))

	for _, c := range [][2]string{{"cn=bl-locked,dc=x", ""}, {"cn=bl-moved,dc=x", "bl-locked@example.com"}} {
		got, err := ldapdn.BindAccount(ctx, nil, testSource, c[0], c[1], "", yes)
		require.ErrorIs(t, err, slithub_signin.ErrAccountLocked, c[0])
		assert.Nil(t, got)
	}
	assert.Equal(t, "cn=bl-locked,dc=x", reload(t, u.ID).LoginName, "a refused account is not re-bound")

	setAttempts(0)
	got, err := ldapdn.BindAccount(ctx, nil, testSource, "cn=bl-locked,dc=x", "", "", yes)
	require.NoError(t, err)
	require.NotNil(t, got, "lockout off")

	setAttempts(5)
	_, err = db.GetEngine(ctx).Where("user_id = ?", u.ID).Cols("locked_until_unix").
		Update(&slithub_signin_model.SigninLock{LockedUntilUnix: timeutil.TimeStampNow() - 1})
	require.NoError(t, err)
	got, err = ldapdn.BindAccount(ctx, nil, testSource, "cn=bl-locked,dc=x", "", "", yes)
	require.NoError(t, err)
	require.NotNil(t, got, "an ended lock")
	assert.Equal(t, u.ID, got.ID)
}

// TestBindAccountMailNeedsStaleDN: the e-mail match takes an account only when the gate accepts its stored DN
// (contract X12a 4.7, D-100); a refused match leaves the account untouched.
func TestBindAccountMailNeedsStaleDN(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a := newAccount(t, "ms-a", testSource, "cn=ms-a,dc=x", "ms-a@example.com")
	for _, gate := range []func(string) bool{func(string) bool { return false }, nil} {
		got, err := ldapdn.BindAccount(ctx, nil, testSource, "cn=ms-b,dc=x", "ms-a@example.com", "ms-b", gate)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, "cn=ms-a,dc=x", reload(t, a.ID).LoginName)
	}
	var seen string
	got, err := ldapdn.BindAccount(ctx, nil, testSource, "cn=ms-b,dc=x", "ms-a@example.com", "ms-b", func(s string) bool { seen = s; return true })
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "cn=ms-a,dc=x", seen, "the gate sees the stored login name")
	assert.Equal(t, "cn=ms-b,dc=x", reload(t, a.ID).LoginName, "D2 re-bind kept")
}

// TestRebindAudited (contract X13 4.13, D-106): a re-bind and an e-mail switch are recorded by the auth-source actor.
func TestRebindAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	events := func(a audit_model.Action) []*audit_model.Event {
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(a)).Find(&evs))
		return evs
	}
	u := newAccount(t, "ra-a", testSource, "cn=ra-a,dc=old", "ra-a@example.com")

	require.NoError(t, ldapdn.RebindDN(ctx, u, "cn=ra-a,dc=new"))
	evs := events(ldapdn.ActionDNRebind)
	require.Len(t, evs, 1, "BR-IAM-02-015 a re-bind is audited")
	assert.Equal(t, user_model.NewAuthSourceUser().ID, evs[0].ActorID)
	require.NoError(t, ldapdn.RebindDN(ctx, u, "CN=ra-a,dc=new"))
	assert.Len(t, events(ldapdn.ActionDNRebind), 1, "the same DN records nothing")

	require.NoError(t, ldapdn.SwitchPrimaryEmail(ctx, u, "ra-a.new@example.com"))
	evs = events(ldapdn.ActionEmailSwitch)
	require.Len(t, evs, 1, "BR-IAM-02-015 an e-mail switch is audited")
	assert.False(t, strings.Contains(evs[0].Metadata, "@"), "the fields hold address IDs, never the address")
}
