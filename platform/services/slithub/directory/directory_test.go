// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/auth/source/oauth2"
	pam_service "gitea.dev/services/auth/source/pam"
	"gitea.dev/services/auth/source/sspi"
	"gitea.dev/services/slithub/directory"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/markbates/goth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "directory-service-test-key"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	t.Helper()
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func newSource(t *testing.T, typ auth.Type, name string, cfg auth.Config) *auth.Source {
	t.Helper()
	src := &auth.Source{Type: typ, Name: name, IsActive: true, Cfg: cfg}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	return src
}

func setGlobal(t *testing.T, on bool) {
	t.Helper()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	_, err := slithub_setting.Set(t.Context(), admin, slithub_setting.ScopeInstance(), registry.KeyAuthExternalSigninEnabled, on)
	require.NoError(t, err)
}

func TestSetSourceOptionsAudited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	src := newSource(t, auth.PAM, "s17-pam", &pam_service.Source{})
	plain := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.ErrorIs(t, directory.SetSourceOptions(ctx, plain, src.ID, optional.Some(false), optional.None[bool]()), util.ErrPermissionDenied)
	assert.Empty(t, events(t, directory.ActionSourceSigninUpdate))

	require.NoError(t, directory.SetSourceOptions(ctx, user_model.NewCliUser(), src.ID, optional.Some(false), optional.Some(true)))
	es := events(t, directory.ActionSourceSigninUpdate)
	require.Len(t, es, 1)
	assert.Contains(t, meta(es[0]), "before")
	assert.Contains(t, meta(es[0]), "after")
	assert.Equal(t, map[string]any{"source": "s17-pam", "signin_enabled": true, "auto_register": false}, meta(es[0])["before"])
	assert.Equal(t, map[string]any{"source": "s17-pam", "signin_enabled": false, "auto_register": true}, meta(es[0])["after"])
}

func TestSigninAllowed(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	src := newSource(t, auth.LDAP, "s17-ldap-signin", &ldap.Source{Name: "s17-ldap-signin"})
	builtin, err := auth.GetSourceByID(ctx, 0)
	require.NoError(t, err)

	assert.True(t, directory.SigninAllowed(ctx, src))
	inactive := *src
	inactive.IsActive = false
	assert.False(t, directory.SigninAllowed(ctx, &inactive), "inactive")

	require.NoError(t, directory.SetSourceOptions(ctx, user_model.NewCliUser(), src.ID, optional.Some(false), optional.None[bool]()))
	assert.False(t, directory.SigninAllowed(ctx, src), "sign-in off")
	require.NoError(t, directory.SetSourceOptions(ctx, user_model.NewCliUser(), src.ID, optional.Some(true), optional.None[bool]()))

	setGlobal(t, false)
	assert.False(t, directory.SigninAllowed(ctx, src), "global off")
	assert.True(t, directory.SigninAllowed(ctx, builtin), "built-in source unaffected by the global switch")
	setGlobal(t, true)
	assert.True(t, directory.SigninAllowed(ctx, src))
}

func TestSSPIOffered(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.False(t, directory.SSPIOffered(ctx), "no SSPI row")
	src := newSource(t, auth.SSPI, "s17-sspi", &sspi.Source{})
	assert.True(t, directory.SSPIOffered(ctx), "active SSPI row")
	setGlobal(t, false)
	assert.False(t, directory.SSPIOffered(ctx), "global off")
	setGlobal(t, true)
	require.NoError(t, directory.SetSourceOptions(ctx, user_model.NewCliUser(), src.ID, optional.Some(false), optional.None[bool]()))
	assert.False(t, directory.SSPIOffered(ctx), "SSPI row with sign-in off")
}

func TestAutoRegisterAllowed(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	defer test.MockVariableValue(&setting.OAuth2Client.EnableAutoRegistration, true)()
	defer test.MockVariableValue(&setting.Service.AllowOnlyInternalRegistration, false)()
	src := &auth.Source{ID: 990017, Type: auth.OAuth2, IsActive: true, Cfg: &oauth2.Source{}}
	assert.False(t, directory.AutoRegisterAllowed(ctx, src), "not listed by default")
	_, err := db.GetEngine(ctx).Exec("INSERT INTO slithub_auth_source (source_id, signin_enabled, auto_register, updated_unix) VALUES (?, ?, ?, ?)", src.ID, true, true, 1)
	require.NoError(t, err)
	assert.True(t, directory.AutoRegisterAllowed(ctx, src), "listed")
	defer test.MockVariableValue(&setting.OAuth2Client.EnableAutoRegistration, false)()
	assert.False(t, directory.AutoRegisterAllowed(ctx, src), "instance switch off")

	g := &goth.User{}
	assert.False(t, directory.AutoRegisterRefused(g.RawData))
	directory.MarkAutoRegisterRefused(g)
	assert.True(t, directory.AutoRegisterRefused(g.RawData))
}

func TestRecordBindRotation(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	// secret-scan:fixture test-only value
	src := newSource(t, auth.LDAP, "s17-ldap-rotate", &ldap.Source{Name: "s17-ldap-rotate", BindDN: "cn=a,dc=corp", BindPassword: "pw-a"})

	save := func(dn, pw string) {
		s, err := auth.GetSourceByID(ctx, src.ID)
		require.NoError(t, err)
		cfg := s.Cfg.(*ldap.Source)
		cfg.BindDN, cfg.BindPassword = dn, pw
		require.NoError(t, auth_service.UpdateSource(ctx, s))
	}
	save("cn=a,dc=corp", "pw-a")
	save("cn=a,dc=corp", "pw-a")
	assert.Empty(t, events(t, directory.ActionBindCredentialRotate), "unchanged values record nothing although the ciphertext changed")

	save("cn=a,dc=corp", "pw-b")
	es := events(t, directory.ActionBindCredentialRotate)
	require.Len(t, es, 1)
	// secret-scan:fixture test-only value
	assert.Equal(t, map[string]any{"source": "s17-ldap-rotate", "bind_password": "changed"}, meta(es[0])["after"])

	save("cn=b,dc=corp", "pw-c")
	es = events(t, directory.ActionBindCredentialRotate)
	require.Len(t, es, 2)
	// secret-scan:fixture test-only value
	assert.Equal(t, map[string]any{"source": "s17-ldap-rotate", "bind_dn": "changed", "bind_password": "changed"}, meta(es[1])["after"])
}

func mkFork(t *testing.T, owner *user_model.User, base *repo_model.Repository, private bool) *repo_model.Repository {
	t.Helper()
	name := base.LowerName + "-fork-" + owner.LowerName
	fork := &repo_model.Repository{OwnerID: owner.ID, OwnerName: owner.Name, LowerName: name, Name: name, IsPrivate: private, IsFork: true, ForkID: base.ID}
	require.NoError(t, db.Insert(t.Context(), fork))
	return fork
}

func readable(ctx context.Context, t *testing.T, repo *repo_model.Repository, u *user_model.User) bool {
	t.Helper()
	p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
	require.NoError(t, err)
	return p.CanRead(unit.TypeCode)
}

func TestRemoveLostForks(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	public := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32})
	require.True(t, private.IsPrivate)
	require.False(t, public.IsPrivate)

	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.False(t, readable(ctx, t, private, outsider))
	lost := mkFork(t, outsider, private, true)
	keptPublic := mkFork(t, outsider, public, true)

	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.True(t, readable(ctx, t, private, member), "fixture: user 2 still reads repo3 through another team")
	keptMember := mkFork(t, member, private, true)

	// BR-IAM-02-020: while the two-factor requirement blocks a member, nothing is deleted
	blocked := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.True(t, readable(ctx, t, private, blocked), "fixture: user 4 reads repo3 through a team")
	keptBlocked := mkFork(t, blocked, private, true)
	require.NoError(t, slithub_signin.SetOrgTwoFactor(ctx, member, org.AsUser(), true, false))
	require.False(t, readable(ctx, t, private, blocked), "fixture: the requirement blocks user 4")
	directory.RemoveLostForks(ctx, blocked, org)
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: keptBlocked.ID})
	// blocked and without any team: the block does not keep the fork
	removed := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	require.False(t, readable(ctx, t, private, removed))
	_, isBlocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, org.AsUser(), removed, true)
	require.NoError(t, err)
	require.True(t, isBlocked, "fixture: the requirement blocks user 8")
	lostBlocked := mkFork(t, removed, private, true)
	directory.RemoveLostForks(ctx, removed, org)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: lostBlocked.ID})
	require.NoError(t, slithub_signin.SetOrgTwoFactor(ctx, member, org.AsUser(), false, false))

	directory.RemoveLostForks(ctx, outsider, org)
	directory.RemoveLostForks(ctx, member, org)

	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: lost.ID})
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: keptPublic.ID})
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: keptMember.ID})
	es := events(t, directory.ActionForkRemove)
	require.Len(t, es, 2)
	var forks []any
	for _, e := range es {
		forks = append(forks, meta(e)["after"].(map[string]any)["fork"])
	}
	assert.ElementsMatch(t, []any{"user5/" + lost.Name, removed.Name + "/" + lostBlocked.Name}, forks)
}

func meta(e *audit_model.Event) map[string]any { return audit_model.DecodeMetadata(e.Metadata) }
