// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package recovery

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
	ldap_source "gitea.dev/services/auth/source/ldap"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func set(t *testing.T, kv ...any) {
	var vs []registry.Value
	for i := 0; i < len(kv); i += 2 {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: kv[i].(string), Value: kv[i+1]})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func resetWindow() {
	window.Lock()
	window.m = map[string][]time.Time{}
	window.Unlock()
}

// prepare empties the audit chain and the recovery tables and creates the setup account "acme_admin".
func prepare(t *testing.T) *user_model.User {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_recovery_model.Setup), new(slithub_recovery_model.Code), new(slithub_signin_model.SigninLock),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
	resetWindow()
	t.Cleanup(test.MockVariableValue(&setting.AppName, "Acme"))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	require.NoError(t, InitSetup(t.Context()))
	u, err := user_model.GetUserByName(t.Context(), "acme_admin")
	require.NoError(t, err)
	return u
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func captureMail(t *testing.T) *[]*sender_service.Message {
	translation.InitLocales(t.Context())
	var sent []*sender_service.Message
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))
	return &sent
}

func admin(t *testing.T) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
}

func noNext(t *testing.T) func(context.Context, string, string) (*user_model.User, *auth_model.Source, error) {
	return func(context.Context, string, string) (*user_model.User, *auth_model.Source, error) {
		t.Fatal("next must not be called for the setup account")
		return nil, nil, nil
	}
}

func TestInitSetupOnFirstStart(t *testing.T) {
	u := prepare(t)
	assert.True(t, u.IsAdmin)
	assert.True(t, u.IsActive)
	assert.False(t, u.MustChangePassword)
	assert.Equal(t, user_model.UserTypeIndividual, u.Type)
	assert.Equal(t, "acme_admin@"+setting.Service.NoReplyAddress, u.Email)
	assert.NotEmpty(t, u.Passwd)
	s, err := slithub_recovery_model.GetSetup(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "acme", s.Shortcode)
	assert.Equal(t, u.ID, s.UserID)

	// X17f: with only the setup account, a first regular administrator can be promoted
	admins := func() (ids []int64) {
		require.NoError(t, db.GetEngine(t.Context()).Table(new(user_model.User)).Where("is_admin = ?", true).Asc("id").Cols("id").Find(&ids))
		return ids
	}
	_, err = db.GetEngine(t.Context()).Where("is_admin = ? AND id <> ?", true, u.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
	require.NoError(t, err)
	require.Equal(t, []int64{u.ID}, admins())
	require.NoError(t, adminflagtest.Promote(t.Context(), adminflagtest.Reload(t, 2)))
	both := admins()
	assert.ElementsMatch(t, []int64{2, u.ID}, both)

	// X17f: a later start keeps the mapping, also one whose account is gone, and the administrators
	for _, id := range []int64{u.ID, 0} {
		_, err = db.GetEngine(t.Context()).ID(s.ID).Cols("user_id").Update(&slithub_recovery_model.Setup{UserID: id})
		require.NoError(t, err)
		s.UserID = id
		require.NoError(t, InitSetup(t.Context()))
		again, err := slithub_recovery_model.GetSetup(t.Context())
		require.NoError(t, err)
		assert.Equal(t, s, again)
		assert.Equal(t, both, admins())
	}

	// the name is taken: a startup problem, no row
	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	before := len(setting.StartupProblems)
	t.Cleanup(func() { setting.StartupProblems = setting.StartupProblems[:before] })
	require.NoError(t, InitSetup(t.Context()))
	assert.Len(t, setting.StartupProblems, before+1)
	s, err = slithub_recovery_model.GetSetup(t.Context())
	require.NoError(t, err)
	assert.Nil(t, s)
	assert.Equal(t, both, admins())
}

func TestShortcodeFromConfigOnceOnly(t *testing.T) {
	prepare(t)
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	cfg, err := setting.NewConfigProviderFromData("[slithub]\nSSO_SHORTCODE = Beta1\n")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	require.NoError(t, InitSetup(t.Context()))
	s, err := slithub_recovery_model.GetSetup(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "beta1", s.Shortcode)
	_, err = user_model.GetUserByName(t.Context(), "beta1_admin")
	require.NoError(t, err)

	cfg2, err := setting.NewConfigProviderFromData("[slithub]\nSSO_SHORTCODE = other\n")
	require.NoError(t, err)
	setting.CfgProvider = cfg2
	require.NoError(t, InitSetup(t.Context()))
	s, err = slithub_recovery_model.GetSetup(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "beta1", s.Shortcode, "a later value is ignored")

	// an invalid value: startup problem, no row
	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	cfg3, err := setting.NewConfigProviderFromData("[slithub]\nSSO_SHORTCODE = a-b\n")
	require.NoError(t, err)
	setting.CfgProvider = cfg3
	before := len(setting.StartupProblems)
	t.Cleanup(func() { setting.StartupProblems = setting.StartupProblems[:before] })
	require.NoError(t, InitSetup(t.Context()))
	assert.Len(t, setting.StartupProblems, before+1)
	s, err = slithub_recovery_model.GetSetup(t.Context())
	require.NoError(t, err)
	assert.Nil(t, s)
}

func TestSignInOnlySetupAccount(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	assert.Len(t, codes, 10)
	assert.Len(t, codes[0], 16)

	called := ""
	next := func(_ context.Context, name, pw string) (*user_model.User, *auth_model.Source, error) {
		called = name + ":" + pw
		return nil, nil, util.ErrNotExist
	}
	_, _, err = SignInForm(ctx, "10.0.0.1:1234", "user2", codes[0], next)
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.Equal(t, "user2:"+codes[0], called, "another name reaches next untouched")

	u, src, err := SignInForm(ctx, "10.0.0.1:1234", " ACME_admin ", codes[0], noNext(t))
	require.NoError(t, err)
	assert.Equal(t, setup.ID, u.ID)
	assert.NotNil(t, src)
	_, _, err = SignInForm(ctx, "10.0.0.1:1234", "acme_admin", codes[0], noNext(t))
	assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword, "single use")

	_, err = Generate(ctx, setup, false)
	require.NoError(t, err, "the setup account is a site administrator")
	_, err = Generate(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), false)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestUseAuditedAndMailed(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	sent := captureMail(t)
	codes, err := Generate(ctx, admin(t), true)
	require.NoError(t, err)
	gen := events(t, ActionCodesGenerate)
	require.Len(t, gen, 1)

	_, _, err = SignInForm(ctx, "10.0.0.2:1", "acme_admin", codes[1], noNext(t))
	require.NoError(t, err)
	use := events(t, ActionCodeUse)
	require.Len(t, use, 1)
	assert.Equal(t, setup.ID, use[0].ActorID)
	assert.Equal(t, "Signed in with a recovery code.", use[0].Message)
	require.NotEmpty(t, *sent)
	for _, m := range *sent {
		assert.NotContains(t, m.To, "acme_admin", "the setup account is not mailed")
	}
	body := (*sent)[0].Body
	assert.Contains(t, body, "acme_admin")
	assert.Contains(t, body, time.Now().UTC().Format("2006-01-02"))
	assert.NotContains(t, body, codes[1])

	n := len(*sent)
	_, _, err = SignInForm(ctx, "10.0.0.2:1", "acme_admin", "wrong-code-xxxxxxx", noNext(t))
	assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
	_, _, err = SignInForm(ctx, "10.0.0.2:1", "acme_admin", "wrong-code-yyyyyyy", noNext(t))
	assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
	assert.Len(t, events(t, ActionCodeRefuse), 2)
	assert.Greater(t, len(*sent), n, "the first refusal of a run is mailed")
	m := len(*sent)
	_, _, _ = SignInForm(ctx, "10.0.0.2:1", "acme_admin", "wrong-code-zzzzzzz", noNext(t))
	assert.Len(t, *sent, m, "later refusals of the run are not mailed")
	for _, e := range events(t, ActionCodeRefuse) {
		assert.NotContains(t, e.Metadata, "wrong-code")
	}
}

func TestRecoveryAttemptsRateLimitedPerAddress(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	set(t, registry.KeyAuthRecoveryAttemptsPerHour, int64(2))
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	for range 2 {
		_, _, err = SignInForm(ctx, "10.0.0.3:1", "acme_admin", "bad", noNext(t))
		assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
	}
	_, _, err = SignInForm(ctx, "10.0.0.3:1", "acme_admin", codes[0], noNext(t))
	var re *slithub_ratelimit.RefusedError
	require.True(t, errors.As(err, &re), "the third attempt of the address is refused")
	assert.Greater(t, re.RetryAfter, time.Duration(0))
	limited := events(t, ActionCodeRefuse)
	assert.Contains(t, limited[len(limited)-1].Metadata, `"limited":true`)

	_, _, err = SignInForm(ctx, "10.0.0.4:1", "acme_admin", codes[0], noNext(t))
	require.NoError(t, err, "another address passes")

	set(t, registry.KeyAuthRecoveryAttemptsPerHour, int64(0))
	_, _, err = SignInForm(ctx, "10.0.0.3:1", "acme_admin", codes[1], noNext(t))
	require.NoError(t, err, "0 turns the limit off")
}

func TestSetupAccountNotLockedOut(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	set(t, registry.KeyAuthLockoutAttempts, int64(1), registry.KeyAuthLockoutMinutes, int64(10))
	check := func(context.Context, *user_model.User, string, string) (*user_model.User, error) {
		return nil, errors.New("wrong")
	}
	for range 3 {
		_, err := slithub_signin.Authenticate(ctx, check, setup, setup.LoginName, "bad")
		assert.EqualError(t, err, "wrong")
	}
	lock, err := slithub_signin_model.GetLock(ctx, setup.ID)
	require.NoError(t, err)
	assert.Nil(t, lock, "no lock row for the setup account")
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	for range 3 {
		_, _, _ = SignInForm(ctx, "10.0.0.5:1", "acme_admin", "bad", noNext(t))
	}
	_, _, err = SignInForm(ctx, "10.0.0.5:1", "acme_admin", codes[0], noNext(t))
	require.NoError(t, err)
}

func newSource(t *testing.T, name string, typ auth_model.Type, active bool) *auth_model.Source {
	var cfg auth_model.Config = &saml_source.Source{}
	if typ == auth_model.LDAP {
		cfg = &ldap_source.Source{}
	}
	s := &auth_model.Source{Type: typ, Name: name, IsActive: active, Cfg: cfg}
	require.NoError(t, db.Insert(t.Context(), s))
	return s
}

func isActive(t *testing.T, id int64) bool {
	s := new(auth_model.Source)
	has, err := db.GetEngine(t.Context()).ID(id).Cols("is_active").Get(s)
	require.NoError(t, err)
	require.True(t, has)
	return s.IsActive
}

// A remembered source that was deleted or is already active again: nothing is switched on, the set is emptied and
// the event says so.
func TestEnableSSOClearsStaleSet(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	gone := newSource(t, "gone-source", auth_model.SAML, true)
	back := newSource(t, "back-source", auth_model.SAML, true)
	_, err := DisableSSO(ctx, admin(t))
	require.NoError(t, err)
	s, err := slithub_recovery_model.GetSetup(ctx)
	require.NoError(t, err)
	stored := s.DisabledSourceIDs()
	require.ElementsMatch(t, []int64{gone.ID, back.ID}, stored)

	_, err = db.DeleteByID[auth_model.Source](ctx, gone.ID)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).ID(back.ID).Cols("is_active").Update(&auth_model.Source{IsActive: true})
	require.NoError(t, err)

	changed, err := EnableSSO(ctx, admin(t))
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.True(t, isActive(t, back.ID))
	s, err = slithub_recovery_model.GetSetup(ctx)
	require.NoError(t, err)
	assert.Empty(t, s.DisabledSourceIDs())
	es := events(t, ActionSSOEnable)
	require.Len(t, es, 1)
	want, err := json.Marshal(map[string]any{"before": map[string]any{"disabled": stored}, "after": map[string]any{"enabled": []int64{}}})
	require.NoError(t, err)
	assert.JSONEq(t, string(want), es[0].Metadata)
}

func TestDisableEnableSSORestoresSet(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	saml := newSource(t, "org-77", auth_model.SAML, true)
	off := newSource(t, "off-source", auth_model.SAML, false)
	ldap := newSource(t, "ldap-source", auth_model.LDAP, true)

	_, err := DisableSSO(ctx, admin(t))
	require.NoError(t, err)
	assert.False(t, isActive(t, saml.ID))
	assert.False(t, isActive(t, off.ID))
	assert.True(t, isActive(t, ldap.ID), "LDAP stays")
	require.Len(t, events(t, ActionSSODisable), 1)
	p, err := Panel(ctx, admin(t))
	require.NoError(t, err)
	assert.Contains(t, p.DisabledSources, "org-77")
	assert.NotContains(t, p.DisabledSources, "off-source")

	_, err = DisableSSO(ctx, admin(t))
	require.NoError(t, err, "nothing active: no change")
	assert.Len(t, events(t, ActionSSODisable), 1)

	other := &user_model.User{Name: "admin2", Email: "admin2@example.com", IsAdmin: true, IsActive: true}
	require.NoError(t, user_model.AdminCreateUser(ctx, other, &user_model.Meta{}))
	_, err = EnableSSO(ctx, other)
	require.NoError(t, err)
	assert.True(t, isActive(t, saml.ID))
	assert.False(t, isActive(t, off.ID), "an inactive source stays inactive")
	require.Len(t, events(t, ActionSSOEnable), 1)
	s, err := slithub_recovery_model.GetSetup(ctx)
	require.NoError(t, err)
	assert.Empty(t, s.DisabledSourceIDs())

	_, err = DisableSSO(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, strings.Contains(events(t, ActionSSOEnable)[0].Metadata, "secret"))
}
