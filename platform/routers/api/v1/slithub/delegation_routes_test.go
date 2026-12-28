// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const delegationPath = "/orgs/org3/service_accounts/user5/delegation"

// prepareDelegation: org3 is owned by user2 with member user4; user5 plays the org-level service account of org3.
func prepareDelegation(t *testing.T) {
	prepareAppRoutes(t)
	ctx := t.Context()
	for _, bean := range []any{new(slithub_delegation_model.Grant), new(slithub_delegation_model.Consent), new(serviceaccount.ServiceAccount)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: 5, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 2}))
}

// sudoCall is call with the Sudo header; a form body is sent form-encoded.
func sudoCall(t *testing.T, r http.Handler, auth, sudo, method, path, body string, form bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
	defer reqDone()
	req = req.WithContext(reqCtx)
	req.Header.Set("Authorization", auth)
	req.Header.Set("Sudo", sudo)
	switch {
	case form:
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case body != "":
		req.Header.Set("Content-Type", "application/json")
	}
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, req)
	return resp
}

// TestDelegateSudoRefusals: contract S40 4.2 and 6 (b), A-138, through the real router.
func TestDelegateSudoRefusals(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	saTok := "token " + newToken(t, 5, auth_model.AccessTokenScopeAll)

	resp := sudoCall(t, r, saTok, "user4", http.MethodGet, "/user", "", false)
	assert.Equal(t, http.StatusForbidden, resp.Code, "no grant: the upstream rule refuses a non-administrator")
	assert.NotContains(t, resp.Body.String(), "delegation:")

	assert.Equal(t, http.StatusNoContent, callBasic(t, r, "user2", "password", http.MethodPut, delegationPath, `{"enabled":true}`).Code) // D-144: the password
	resp = sudoCall(t, r, saTok, "user4", http.MethodGet, "/user", "", false)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule consent")

	assert.Equal(t, http.StatusNoContent, callBasic(t, r, "user4", "password", http.MethodPut, "/user/delegation_consents/org3", "").Code) // D-144

	resp = sudoCall(t, r, saTok, "user1", http.MethodGet, "/user", "", false)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule target", "an administrator is never a target")

	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user5:password"))
	resp = sudoCall(t, r, basic, "user4", http.MethodGet, "/user", "", false)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule token", "a password credential is refused")

	resp = sudoCall(t, r, saTok, "user4", http.MethodGet, "/user/emails", "", false)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule targets", "untargeted route")

	resp = sudoCall(t, r, saTok, "user4", http.MethodGet, "/user", "", false)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var me struct {
		Login string `json:"login"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &me))
	assert.Equal(t, "user4", me.Login, "the request runs as the member")

	// routes that take a second owner from the body: org6 lies outside the grant subtree of org3
	for _, c := range []struct{ path, body string }{
		{"/repos/user2/repo1/forks", `{"organization":"org6"}`},
		{"/repos/user2/repo1/generate", `{"owner":"org6","name":"s40-gen"}`},
		{"/repos/user2/repo1/transfer", `{"new_owner":"org6"}`},
	} {
		resp = sudoCall(t, r, saTok, "user4", http.MethodPost, c.path, c.body, false)
		assert.Equal(t, http.StatusForbidden, resp.Code, c.path)
		assert.Contains(t, resp.Body.String(), "rule targets", c.path)
	}
	resp = sudoCall(t, r, saTok, "user4", http.MethodPost, "/repos/user2/repo1/forks", "organization=org6", true)
	assert.Equal(t, http.StatusForbidden, resp.Code, "a form-encoded body is read the same way")
	assert.Contains(t, resp.Body.String(), "rule targets")
	// org3 lies in the subtree but user5 is no owner of it: as POST /orgs/org3/repos, refused by rule intersection
	subtree := []struct{ path, body string }{
		{"/repos/user2/repo1/forks", `{"organization":"org3"}`},
		{"/repos/user2/repo1/generate", `{"owner":"org3","name":"s40-gen"}`},
		{"/repos/user2/repo1/transfer", `{"new_owner":"org3"}`},
	}
	for _, c := range subtree {
		resp = sudoCall(t, r, saTok, "user4", http.MethodPost, c.path, c.body, false)
		assert.Equal(t, http.StatusForbidden, resp.Code, c.path)
		assert.Contains(t, resp.Body.String(), "rule intersection", c.path)
	}
	// the member's own namespace passes the body check (the source repository is then refused by hook 2)
	for _, c := range []struct{ path, body string }{
		{"/repos/user2/repo1/forks", `{}`},
		{"/repos/user2/repo1/generate", `{"owner":"user4","name":"s40-gen"}`},
	} {
		resp = sudoCall(t, r, saTok, "user4", http.MethodPost, c.path, c.body, false)
		assert.NotContains(t, resp.Body.String(), "rule targets", c.path)
		assert.NotContains(t, resp.Body.String(), "rule intersection", c.path)
	}
	// a service account that owns org3 passes the body check into it
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Delete(&organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5})
	})
	for _, c := range subtree {
		resp = sudoCall(t, r, saTok, "user4", http.MethodPost, c.path, c.body, false)
		assert.NotContains(t, resp.Body.String(), "rule targets", c.path)
		assert.NotContains(t, resp.Body.String(), "rule intersection", c.path)
	}
}

// TestDelegationRoutes: the access checks on the grant and consent routes (contract S40 6 (b)).
func TestDelegationRoutes(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()

	noScope := newToken(t, 2, auth_model.AccessTokenScopeReadUser)
	assert.Equal(t, http.StatusForbidden, call(t, r, noScope, http.MethodGet, delegationPath, "").Code, "grant route without the organization scope")
	noUserScope := newToken(t, 4, auth_model.AccessTokenScopeReadOrganization)
	assert.Equal(t, http.StatusForbidden, call(t, r, noUserScope, http.MethodGet, "/user/delegation_consents", "").Code, "consent route without the user scope")

	publicOnly := newToken(t, 2, "public-only,write:organization,write:user")
	assert.Equal(t, http.StatusForbidden, call(t, r, publicOnly, http.MethodGet, delegationPath, "").Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, publicOnly, http.MethodGet, "/user/delegation_consents", "").Code)

	restricted := restrictedToken(t, "s40-r", 3) // restricted to org3: the target is inside, the credential is refused
	assert.Equal(t, http.StatusForbidden, call(t, r, restricted.Token, http.MethodGet, delegationPath, "").Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, restricted.Token, http.MethodGet, "/user/delegation_consents", "").Code)

	all := newToken(t, 2, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", all, http.MethodPut, delegationPath, `{"enabled":true}`).Code, "token as the Basic password")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", all, http.MethodPut, "/user/delegation_consents/org3", "").Code, "token as the Basic password")
	// D-144: a token in the Authorization header cannot give a grant or a consent
	assert.Equal(t, http.StatusUnauthorized, call(t, r, all, http.MethodPut, delegationPath, `{"enabled":true}`).Code, "owner token header")
	memberAll := newToken(t, 4, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, memberAll, http.MethodPut, "/user/delegation_consents/org3", "").Code, "member token header")
	g, err := slithub_delegation_model.GetGrant(t.Context(), 5)
	require.NoError(t, err)
	assert.Nil(t, g, "nothing written")
	ok, err := slithub_delegation_model.HasConsent(t.Context(), 4, 3)
	require.NoError(t, err)
	assert.False(t, ok, "nothing written")

	member := newToken(t, 4, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusForbidden, call(t, r, member, http.MethodGet, delegationPath, "").Code, "non-owner")
	assert.Equal(t, http.StatusForbidden, call(t, r, member, http.MethodPut, delegationPath, `{"enabled":true}`).Code, "non-owner")

	resp := call(t, r, all, http.MethodGet, delegationPath, "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"enabled":false`)

	for _, orgID := range []int64{3, 6, 7} {
		require.NoError(t, db.Insert(t.Context(), &slithub_delegation_model.Consent{UserID: 4, OrgID: orgID, CreatedUnix: timeutil.TimeStampNow()}))
	}
	resp = call(t, r, member, http.MethodGet, "/user/delegation_consents?limit=2", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var list []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	assert.Len(t, list, 2)
	assert.Equal(t, "3", resp.Header().Get("X-Total-Count"))
	assert.Contains(t, resp.Header().Get("Link"), `rel="next"`)

	// hook 2 holds for a service account that owns the granting organisation: outside the subtree is 404
	assert.Equal(t, http.StatusNoContent, callBasic(t, r, "user2", "password", http.MethodPut, delegationPath, `{"enabled":true}`).Code)
	ownOrg3(t)
	saTok := "token " + newToken(t, 5, auth_model.AccessTokenScopeAll)
	resp = sudoCall(t, r, saTok, "user4", http.MethodGet, "/repos/org17/big_test_public_4", "", false)
	assert.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
}

// ownOrg3 makes the service account user5 an owner of org3 for the rest of the test.
func ownOrg3(t *testing.T) {
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Delete(&organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5})
	})
}

// delegateFor gives the grant of user5 in org3 and the consent of member, both with the password (D-144), and
// returns the token header of the service account.
func delegateFor(t *testing.T, r *web.Router, member string) string {
	require.Equal(t, http.StatusNoContent, callBasic(t, r, "user2", "password", http.MethodPut, delegationPath, `{"enabled":true}`).Code)
	require.Equal(t, http.StatusNoContent, callBasic(t, r, member, "password", http.MethodPut, "/user/delegation_consents/org3", "").Code)
	return "token " + newToken(t, 5, auth_model.AccessTokenScopeAll)
}

// TestDelegateSudoKeepsUserClass (X15-11 (a), A-138): a delegated request keeps the external class of the member.
func TestDelegateSudoKeepsUserClass(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Table("login_source").Insert(map[string]any{
		"id": 931, "type": 6, "name": "x16d-dex", "is_active": true, "is_sync_enabled": false, "cfg": "{}", "created_unix": 0, "updated_unix": 0,
	})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE `user` SET login_source = ? WHERE id = ?", 931, 4)
	require.NoError(t, err)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyUserclassExternalSources, Value: "x16d-dex"}})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user4")
	restricted := func(resp *httptest.ResponseRecorder) bool {
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var me struct {
			Login      string `json:"login"`
			Restricted bool   `json:"restricted"`
		}
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &me))
		assert.Equal(t, "user4", me.Login)
		return me.Restricted
	}
	assert.True(t, restricted(sudoCall(t, r, saTok, "user4", http.MethodGet, "/user", "", false)), "delegated: the class of the member")
	assert.True(t, restricted(call(t, r, newToken(t, 4, auth_model.AccessTokenScopeAll), http.MethodGet, "/user", "")), "the own token of the member")
}

// TestPeekFormBounded (X15-11 (b)): a delegated body above the peek bound answers 413 and the route does not run.
func TestPeekFormBounded(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user4")
	const peekLimit = 1 << 20 // delegationPeekLimit
	body := `{"organization":"` + strings.Repeat("a", peekLimit) + `"}`
	resp := sudoCall(t, r, saTok, "user4", http.MethodPost, "/repos/user2/repo1/forks", body, false)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule body")
	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: 4, LowerName: "repo1"})
}

// TestDelegatedOwnerLookupError (X15-11 (c)): a failing owner read answers 500, never the 403 of a refusal.
func TestDelegatedOwnerLookupError(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user4")
	_, err := db.GetEngine(t.Context()).Exec("ALTER TABLE team RENAME TO team_x16d")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE team_x16d RENAME TO team")
		require.NoError(t, err)
	})
	resp := sudoCall(t, r, saTok, "user4", http.MethodPost, "/repos/user2/repo1/forks", `{"organization":"org3"}`, false)
	assert.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
}

// TestDelegatedOwnerOnlyReads (X15-29 (a), D-141): a delegated read of an owner-only organisation route needs the
// service account to be an owner; other reads keep the rights of the member.
func TestDelegatedOwnerOnlyReads(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user2") // user2 owns org3; user5 does not
	for _, p := range []string{"/orgs/org3/hooks", "/orgs/org3/actions/secrets"} {
		resp := sudoCall(t, r, saTok, "user2", http.MethodGet, p, "", false)
		assert.Equal(t, http.StatusForbidden, resp.Code, p)
		assert.Contains(t, resp.Body.String(), "rule intersection", p)
	}
	resp := sudoCall(t, r, saTok, "user2", http.MethodGet, "/orgs/org3/repos", "", false)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	ownOrg3(t)
	resp = sudoCall(t, r, saTok, "user2", http.MethodGet, "/orgs/org3/hooks", "", false)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}

// TestDelegatedOwnNamespaceStandingAccess (X15-29 (b), D-142): no delegated request leaves standing access, also in
// the own namespace of the member; a contents write stays allowed.
func TestDelegatedOwnNamespaceStandingAccess(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user2")
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPut, "/repos/user2/repo1/collaborators/user5", `{"permission":"write"}`},
		{http.MethodPost, "/repos/user2/repo1/keys", `{"title":"x16d","key":"ssh-ed25519 AAAA"}`},
		{http.MethodPost, "/repos/user2/repo1/push_mirrors/any/host_key", `{"fingerprint":"SHA256:x"}`}, // slithub: BR-REPO-03-029
	} {
		resp := sudoCall(t, r, saTok, "user2", c.method, c.path, c.body, false)
		assert.Equal(t, http.StatusForbidden, resp.Code, c.path)
		assert.Contains(t, resp.Body.String(), "rule standing_access", c.path)
	}
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: 1, UserID: 5})
	// a contents write is no standing access; the unit-test tree has no gitea binary for the pre-receive hook, so the
	// 201 of the write is proved on the lane (10-GOV-02.p15.spec.ts) and here a write without Git answers 201
	content := base64.StdEncoding.EncodeToString([]byte("x16d"))
	resp := sudoCall(t, r, saTok, "user2", http.MethodPut, "/repos/user2/repo1/contents/x16d.txt", `{"content":"`+content+`","message":"x16d"}`, false)
	assert.NotContains(t, resp.Body.String(), "delegation:", resp.Body.String())
	resp = sudoCall(t, r, saTok, "user2", http.MethodPost, "/repos/user2/repo1/issues", `{"title":"x16d"}`, false)
	assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
}

// TestDelegatedIntersection (S40 6 (b)): on a subtree repository the permission is the intersection of the member
// (admin) and the service account (read).
func TestDelegatedIntersection(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	r := apiv1.Routes()
	saTok := delegateFor(t, r, "user2")
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo3, sa, perm.AccessModeRead))
	resp := sudoCall(t, r, saTok, "user2", http.MethodGet, "/repos/org3/repo3", "", false)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	resp = sudoCall(t, r, saTok, "user2", http.MethodPatch, "/repos/org3/repo3", `{"description":"x16d"}`, false)
	assert.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.NotEqual(t, "x16d", unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}).Description)
}
