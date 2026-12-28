// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	apiv1 "gitea.dev/routers/api/v1"
	web_repo "gitea.dev/routers/web/repo"
	"gitea.dev/services/contexttest"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inside = "192.0.2.7"

func prepareIPAllow(t *testing.T) {
	prepareAuditDB(t)
	slithub_ipallow.ResetCache()
	// the API user bucket and the secondary limits are shared by every test of this binary; these tests turn them off
	// (A-33); prepareAuditDB restores the registry
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIUserPerMinute, Value: int64(0)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSecondaryEnabled, Value: false}, // cpu_time and endpoint points
	})
	t.Cleanup(test.MockVariableValue(slithub_auth.AdminRequireTwoFactorForTest, func() bool { return false })) // user 1 has no second factor
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
}

// TestIPAllowRoutes (contract S47 5.2): the four permission points and the 201, 409, 422, 404 and 204 answers.
func TestIPAllowRoutes(t *testing.T) {
	prepareIPAllow(t)
	r := apiv1.Routes()
	owner := newToken(t, 2, auth_model.AccessTokenScopeAll)
	member := newToken(t, 4, auth_model.AccessTokenScopeAll)

	resp := call(t, r, owner, http.MethodPost, "/orgs/org3/ip_allowlist", `{"cidr":"192.0.2.0/24","description":"office"}`)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var e struct {
		ID   int64  `json:"id"`
		CIDR string `json:"cidr"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &e))
	assert.Equal(t, "192.0.2.0/24", e.CIDR)

	for body, want := range map[string]int{
		`{"cidr":"192.0.2.0/24"}`: http.StatusConflict,
		`{"cidr":"0.0.0.0/0"}`:    http.StatusUnprocessableEntity,
		`{"cidr":"::/0"}`:         http.StatusUnprocessableEntity,
		`{"cidr":"x"}`:            http.StatusUnprocessableEntity,
		`{"cidr":"192.0.2.1","description":"` + strings.Repeat("d", 256) + `"}`: http.StatusUnprocessableEntity,
	} {
		resp := callAt(t, r, owner, http.MethodPost, "/orgs/org3/ip_allowlist", body, inside)
		assert.Equal(t, want, resp.Code, "%s: %s", body, resp.Body.String())
		assert.Contains(t, resp.Body.String(), "rule ip_allow_", body)
	}

	resp = callAt(t, r, owner, http.MethodGet, "/orgs/org3/ip_allowlist?limit=1", "", inside)
	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"))

	assert.Equal(t, http.StatusForbidden, call(t, r, member, http.MethodGet, "/orgs/org3/ip_allowlist", "").Code, "a member: the address gate (no address) or reqOrgOwnership")
	assert.Equal(t, http.StatusForbidden, callAt(t, r, member, http.MethodGet, "/orgs/org3/ip_allowlist", "", inside).Code, "a member from inside: reqOrgOwnership")
	assert.Equal(t, http.StatusNotFound, callAt(t, r, owner, http.MethodDelete, "/orgs/org3/ip_allowlist/999999", "", inside).Code)
	assert.Equal(t, http.StatusForbidden, callAt(t, r, owner, http.MethodGet, "/repos/org3/repo3", "", "198.51.100.7").Code, "BR-ORG-04-018 #2 from outside")
	assert.NotEqual(t, http.StatusForbidden, callAt(t, r, owner, http.MethodGet, "/repos/org3/repo3", "", inside).Code, "from inside")
	assert.Equal(t, http.StatusForbidden, call(t, r, owner, http.MethodGet, "/repos/org3/repo3", "").Code, "BR-ORG-04-018 #2 no address while the list is in force")
	assert.Equal(t, http.StatusNoContent, callAt(t, r, owner, http.MethodDelete, "/orgs/org3/ip_allowlist/"+jsonInt(e.ID), "", inside).Code)
	assert.NotEqual(t, http.StatusForbidden, call(t, r, owner, http.MethodGet, "/repos/org3/repo3", "").Code, "no list: served")

	admin := newToken(t, 1, auth_model.AccessTokenScopeAll)
	resp = call(t, r, admin, http.MethodPost, "/admin/ip_allowlist", `{"cidr":"198.51.100.0/24"}`)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assert.Equal(t, http.StatusForbidden, call(t, r, owner, http.MethodGet, "/admin/ip_allowlist", "").Code, "not a site administrator")
	assert.NotEqual(t, http.StatusForbidden, call(t, r, owner, http.MethodGet, "/repos/org3/repo3", "").Code, "an instance range alone never restricts")
}

// TestCheckIPNeedsWriteScope (contract S47 5.2): check is a POST, so the group guard demands write scope.
func TestCheckIPNeedsWriteScope(t *testing.T) {
	prepareIPAllow(t)
	r := apiv1.Routes()
	body := `{"address":"192.0.2.7"}`
	assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 2, auth_model.AccessTokenScopeReadOrganization), http.MethodPost, "/orgs/org3/ip_allowlist/check", body).Code)
	resp := call(t, r, newToken(t, 2, auth_model.AccessTokenScopeWriteOrganization), http.MethodPost, "/orgs/org3/ip_allowlist/check", body)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var c struct {
		Allowed bool `json:"allowed"`
		InForce bool `json:"in_force"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &c))
	assert.True(t, c.Allowed, "no list: allowed")
	assert.False(t, c.InForce)
	assert.Equal(t, http.StatusUnprocessableEntity, call(t, r, newToken(t, 2, auth_model.AccessTokenScopeWriteOrganization), http.MethodPost, "/orgs/org3/ip_allowlist/check", `{"address":"nope"}`).Code)

	assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 1, auth_model.AccessTokenScopeReadAdmin), http.MethodPost, "/admin/ip_allowlist/check", body).Code)
	assert.Equal(t, http.StatusOK, call(t, r, newToken(t, 1, auth_model.AccessTokenScopeWriteAdmin), http.MethodPost, "/admin/ip_allowlist/check", body).Code)
}

// callAt is call with the client address addr in the request context, as the address middleware of NormalRoutes
// stores it (the test router serves without the /api/v1 prefix, so the guarded paths do not apply here).
func callAt(t *testing.T, r *web.Router, token, method, path, body, addr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(slithub_ipallow.WithAddr(reqctx.NewRequestContextForTest(t), addr))
	req.Header.Set("Authorization", "token "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, req)
	return resp
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// TestOrgRefusalConcealsPrivateOrg (contract S47 Reading (p)): over REST, an outsider gets for a private
// organisation with a list the answer of an unknown organisation; a member keeps the 403. No request has an address.
func TestOrgRefusalConcealsPrivateOrg(t *testing.T) {
	prepareIPAllow(t)
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	r := apiv1.Routes()
	outsider := newToken(t, 8, auth_model.AccessTokenScopeAll)

	got := call(t, r, outsider, http.MethodGet, "/orgs/privated_org", "")
	unknown := call(t, r, outsider, http.MethodGet, "/orgs/no-such-owner", "")
	require.Equal(t, http.StatusNotFound, unknown.Code)
	assert.Equal(t, unknown.Code, got.Code)
	assert.Equal(t, unknown.Body.String(), got.Body.String())
	assert.Equal(t, unknown.Header().Get("Content-Type"), got.Header().Get("Content-Type"))

	member := call(t, r, newToken(t, 5, auth_model.AccessTokenScopeAll), http.MethodGet, "/orgs/privated_org", "")
	assert.Equal(t, http.StatusForbidden, member.Code, member.Body.String())
	assert.Contains(t, member.Body.String(), "allow list of privated_org")

	// amendment r7: a public-only token of an auditor or a member gets the answer of an unknown organisation
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 8, true))
	t.Cleanup(func() { _ = slithub_userclass_model.SetAuditorRow(context.Background(), 8, false) })
	for name, uid := range map[string]int64{"an auditor": 8, "a member": 5} {
		control := call(t, r, newToken(t, uid, auth_model.AccessTokenScopeReadOrganization), http.MethodGet, "/orgs/privated_org", "")
		assert.Equal(t, http.StatusForbidden, control.Code, "%s, unrestricted token", name)
		assert.Contains(t, control.Body.String(), "allow list of privated_org", name)

		publicOnly := newToken(t, uid, "public-only,read:organization")
		got := call(t, r, publicOnly, http.MethodGet, "/orgs/privated_org", "")
		unknown := call(t, r, publicOnly, http.MethodGet, "/orgs/no-such-owner", "")
		assert.Equal(t, http.StatusNotFound, unknown.Code, name)
		assert.Equal(t, unknown.Code, got.Code, "%s, public-only token", name)
		assert.Equal(t, unknown.Body.String(), got.Body.String(), name)
		assert.Equal(t, unknown.Header().Get("Content-Type"), got.Header().Get("Content-Type"), name)
	}
}

// TestRestrictedTokenRefusedBeforeAllowList (contract S47 amendment r7): a token restricted to another owner is
// answered 404 by the earlier guard, over REST and over Git; the disclosure rule of the address refusal relies on
// that order.
func TestRestrictedTokenRefusedBeforeAllowList(t *testing.T) {
	prepareIPAllow(t)
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	tok := &auth_model.AccessToken{UID: 5, Name: "s47-restricted", Scope: "write:organization,write:repository"}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: tok.ID, OwnerID: 5}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("token_id = ?", tok.ID).Delete(new(tokenscope.Restriction))
	})

	t.Run("REST", func(t *testing.T) {
		r := apiv1.Routes()
		got := call(t, r, tok.Token, http.MethodGet, "/orgs/privated_org", "")
		assert.Equal(t, http.StatusNotFound, got.Code, got.Body.String())
		assert.NotContains(t, got.Body.String(), "privated_org")
		control := call(t, r, newToken(t, 5, auth_model.AccessTokenScopeReadOrganization), http.MethodGet, "/orgs/privated_org", "")
		assert.Equal(t, http.StatusForbidden, control.Code, "the same member without the restriction")
	})

	t.Run("Git", func(t *testing.T) {
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 23})
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 41})
		// the real entry of Git over HTTP, so the order of its guards is the one under test
		refs := func(restricted bool) (int, string) {
			ctx, resp := contexttest.MockContext(t, "GET /privated_org/"+repo.Name+".git/info/refs?service=git-upload-pack")
			contexttest.LoadUser(t, ctx, 5)
			ctx.ContextUser = owner
			ctx.SetPathParam("reponame", repo.Name+".git")
			ctx.IsBasicAuth = true
			if restricted {
				ctx.Data["ApiTokenScope"] = tok.Scope
				ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:" + strconv.FormatInt(tok.ID, 10)
			}
			web_repo.GetInfoRefs(ctx)
			return resp.Code, resp.Body.String()
		}
		code, body := refs(true)
		assert.Equal(t, http.StatusNotFound, code, body)
		assert.NotContains(t, body, "allow list")
		code, body = refs(false)
		assert.Equal(t, http.StatusForbidden, code, "the same member without the restriction")
		assert.Contains(t, body, "privated_org")
	})
}
