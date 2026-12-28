// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthtoken

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_oauthtoken_model.Token), new(slithub_oauthtoken_model.AppScope)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func lastEvent(t *testing.T, action audit_model.Action) (*audit_model.Event, map[string]any) {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, string(action))
	return e, audit_model.DecodeMetadata(e.Metadata)
}

func record(t *testing.T, jti string) *slithub_oauthtoken_model.Token {
	r, err := slithub_oauthtoken_model.Get(t.Context(), jti)
	require.NoError(t, err)
	require.NotNil(t, r)
	return r
}

func TestIssueCapRevokesOldestUnused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	grant := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Grant{ID: 1})
	var jtis []string
	for range 11 {
		jti, err := Issue(ctx, grant)
		require.NoError(t, err)
		jtis = append(jtis, jti)
	}
	assert.NotZero(t, record(t, jtis[0]).RevokedUnix, "the eleventh issue revokes the oldest unused")
	assert.Equal(t, slithub_oauthtoken_model.ReasonCap, record(t, jtis[0]).RevokeReason)
	assert.Zero(t, record(t, jtis[1]).RevokedUnix)
	assert.EqualValues(t, 1, countEvents(t, ActionOAuthTokenRevoke))
	_, meta := lastEvent(t, ActionOAuthTokenRevoke)
	assert.Equal(t, "cap", meta["after"].(map[string]any)["reason"])

	// used rows are skipped: jtis[1] used, so jtis[2] goes
	assert.True(t, slithub_oauthtoken_model.Check(ctx, jtis[1], grant.ID, true))
	_, err := Issue(ctx, grant)
	require.NoError(t, err)
	assert.Zero(t, record(t, jtis[1]).RevokedUnix)
	assert.NotZero(t, record(t, jtis[2]).RevokedUnix)

	// all used: the oldest goes
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyOAuthTokensPerScope, Value: int64(1)}})
	active, err := slithub_oauthtoken_model.Active(ctx, grant.UserID, grant.ApplicationID, grant.Scope, now())
	require.NoError(t, err)
	for _, r := range active {
		slithub_oauthtoken_model.Check(ctx, strconv.FormatInt(r.ID, 10), grant.ID, true)
	}
	last, err := Issue(ctx, grant)
	require.NoError(t, err)
	active, err = slithub_oauthtoken_model.Active(ctx, grant.UserID, grant.ApplicationID, grant.Scope, now())
	require.NoError(t, err)
	require.Len(t, active, 1)
	assert.Equal(t, last, strconv.FormatInt(active[0].ID, 10))
}

func TestRevokeByClient(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	grant := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Grant{ID: 1})
	own := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1})
	foreign := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 2})
	jti, err := Issue(ctx, grant)
	require.NoError(t, err)

	require.NoError(t, RevokeByClient(ctx, foreign, grant.ID, jti))
	assert.Zero(t, record(t, jti).RevokedUnix, "another client: no effect")
	require.NoError(t, RevokeByClient(ctx, own, grant.ID, jti))
	assert.Equal(t, slithub_oauthtoken_model.ReasonClient, record(t, jti).RevokeReason)
	assert.False(t, slithub_oauthtoken_model.Check(ctx, jti, grant.ID, false))
	_, meta := lastEvent(t, ActionOAuthTokenRevoke)
	assert.Equal(t, own.ClientID, meta["before"].(map[string]any)["client_id"])
	require.NoError(t, RevokeByClient(ctx, own, grant.ID, "999999"), "unknown token: no effect")

	// a token without jti deletes its grant
	other := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Grant{ID: 2})
	require.NoError(t, RevokeByClient(ctx, own, other.ID, ""))
	unittest.AssertNotExistsBean(t, &auth_model.OAuth2Grant{ID: 2})
	_, meta = lastEvent(t, ActionOAuthTokenRevoke)
	assert.Equal(t, "client_grant", meta["after"].(map[string]any)["reason"])
}

func TestAppScope(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	set := func(s ...string) { require.NoError(t, slithub_oauthtoken_model.SetAppScopes(ctx, 1, s, 1)) }
	check := func(req, wantEff, wantOut string) {
		t.Helper()
		eff, out, err := AppScope(ctx, 1, req)
		require.NoError(t, err)
		assert.Equal(t, wantOut, out, req)
		if wantOut == "" {
			assert.Equal(t, wantEff, eff, req)
		}
	}
	check("read:repository", "read:repository", "") // no list
	set("openid", "read:user")
	check("openid read:user", "openid read:user", "")
	check("read:repository", "", "read:repository")
	check("bogus:x", "", "bogus:x")
	check("public-only read:user", "", "public-only")
	check("openid profile", "", "profile")
	check("openid", "openid read:user", "") // no API scope: the registered ones are added
	set("write:user")
	check("read:user", "read:user", "")
	set("all", "public-only")
	check("write:repository public-only", "write:repository public-only", "")
	check("openid", "", "openid")
}

func TestSetAppScopes(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	orgApp := &auth_model.OAuth2Application{UID: 3, Name: "org-app", ClientID: "s20-org-app", RedirectURIs: []string{"https://example.com"}}
	sysApp := &auth_model.OAuth2Application{UID: 0, Name: "sys-app", ClientID: "s20-sys-app", RedirectURIs: []string{"https://example.com"}}
	require.NoError(t, db.Insert(ctx, orgApp))
	require.NoError(t, db.Insert(ctx, sysApp))

	_, err := SetAppScopes(ctx, member, 2, []string{"read:user"})
	assert.ErrorIs(t, err, util.ErrNotExist, "stranger")
	got, err := SetAppScopes(ctx, owner, orgApp.ID, []string{"read:user", "read:user"})
	require.NoError(t, err)
	assert.Equal(t, []string{"read:user"}, got)
	_, meta := lastEvent(t, ActionOAuthAppScopesSet)
	assert.Equal(t, []any{"read:user"}, meta["after"].(map[string]any)["scopes"])
	_, err = SetAppScopes(ctx, member, orgApp.ID, []string{"read:user"})
	assert.ErrorIs(t, err, util.ErrNotExist, "organisation member")
	_, err = GetAppScopes(ctx, member, orgApp.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)

	_, err = SetAppScopes(ctx, owner, sysApp.ID, []string{"read:user"})
	assert.ErrorIs(t, err, util.ErrNotExist, "non-administrator on an instance-wide app")
	_, err = SetAppScopes(ctx, admin, sysApp.ID, []string{"read:user"})
	require.NoError(t, err)
	e, _ := lastEvent(t, ActionOAuthAppScopesSet)
	assert.Equal(t, audit_model.ScopeSystem, e.ScopeType)

	_, err = SetAppScopes(ctx, owner, 2, []string{"bogus:x"})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule scope")
	_, err = SetAppScopes(ctx, owner, 2, []string{"openid"})
	assert.ErrorContains(t, err, "rule api_scope")
	got, err = GetAppScopes(ctx, owner, orgApp.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"read:user"}, got)
}

func TestRolesForUser(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	roles := RolesForUser(ctx, owner, false)
	assert.Contains(t, roles, "org3:owner")
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	assert.Contains(t, RolesForUser(ctx, member, false), "org3:maintainer")
	for _, r := range RolesForUser(ctx, owner, true) {
		assert.NotEqual(t, "privated_org:owner", r, "public-only hides private organisations")
	}
}

func TestSecretInBodyAndHeader(t *testing.T) {
	mk := func(body string, basic bool) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/login/oauth/access_token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basic {
			r.SetBasicAuth("id", "secret")
		}
		return r
	}
	assert.True(t, SecretInBodyAndHeader(mk(url.Values{"client_secret": {"secret"}}.Encode(), true)))
	assert.False(t, SecretInBodyAndHeader(mk(url.Values{"client_secret": {"secret"}}.Encode(), false)))
	assert.False(t, SecretInBodyAndHeader(mk(url.Values{"client_id": {"id"}}.Encode(), true)))
}

func TestIsOAuthCredential(t *testing.T) {
	assert.True(t, IsOAuthCredential(map[string]any{middleware.ContextDataKeyAuthCredential: "oauth2-grant:4"}))
	assert.False(t, IsOAuthCredential(map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:4"}))
	assert.False(t, IsOAuthCredential(map[string]any{}))
	assert.True(t, errors.Is(ErrRegistryOAuth, util.ErrPermissionDenied))
}

func TestIntrospectScope(t *testing.T) {
	assert.Equal(t, "all", IntrospectScope(""))
	assert.Equal(t, "openid read:user", IntrospectScope("openid read:user"))
}

func TestCatalogue(t *testing.T) {
	c := Catalogue()
	for _, s := range []string{"openid", "all", "public-only", "read:repository", "write:repository", "read:package", "read:user"} {
		assert.Contains(t, c, s)
	}
}

func TestSecretInQuery(t *testing.T) {
	assert.True(t, SecretInQuery(httptest.NewRequest(http.MethodPost, "/login/oauth/access_token?client_secret=x", nil)))
	assert.True(t, SecretInQuery(httptest.NewRequest(http.MethodPost, "/login/oauth/introspect?code_verifier=x", nil)))
	assert.False(t, SecretInQuery(httptest.NewRequest(http.MethodPost, "/login/oauth/access_token?grant_type=x", nil)))
}
