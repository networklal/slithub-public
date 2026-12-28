// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_apps "gitea.dev/services/slithub/apps"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareAppRoutes(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
}

func createdID(t *testing.T, body []byte) int64 {
	var got struct {
		ID int64 `json:"id"`
	}
	require.NoError(t, json.Unmarshal(body, &got))
	require.NotZero(t, got.ID)
	return got.ID
}

func keyCount(t *testing.T, appID int64) int {
	keys, err := apps_model.ListKeys(t.Context(), appID)
	require.NoError(t, err)
	return len(keys)
}

// TestAppCredentialRoutesNeedBasicAuth: contract X12c 4.1 (X12a-03, A-131, BR-API-04-007): the app routes that create
// an app, return a key, install or approve refuse a token caller with 401 and change nothing.
func TestAppCredentialRoutesNeedBasicAuth(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	body := `{"name":"x12c-app","default_permissions":{"contents":"read"},"visibility":"public"}`

	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPost, "/user/apps", body).Code)
	unittest.AssertNotExistsBean(t, &apps_model.App{OwnerID: 2, LowerName: "x12c-app"})
	resp := callBasic(t, r, "user2", "password", http.MethodPost, "/user/apps", body)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	id := createdID(t, resp.Body.Bytes())
	app := "/apps/" + strconv.FormatInt(id, 10)

	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPost, app+"/keys", "").Code)
	assert.Zero(t, keyCount(t, id))
	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPatch, app, `{"description":"x"}`).Code)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPost, "/user/installations", `{"app_id":`+strconv.FormatInt(id, 10)+`,"repositories":["repo1"]}`).Code)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPost, "/orgs/org3/apps", `{"name":"x12c-org","default_permissions":{"contents":"read"}}`).Code)
	assert.Equal(t, http.StatusOK, call(t, r, tok, http.MethodGet, app+"/keys", "").Code)

	resp = callBasic(t, r, "user2", "password", http.MethodPost, app+"/keys", "")
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var key struct {
		ID         int64  `json:"id"`
		PrivateKey string `json:"private_key"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &key))
	assert.NotEmpty(t, key.PrivateKey)
	assert.Equal(t, http.StatusNoContent, call(t, r, tok, http.MethodDelete, app+"/keys/"+strconv.FormatInt(key.ID, 10), "").Code)

	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1})) // the F6 administrator guard passes
	admin := newToken(t, 1, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, admin, http.MethodPost, "/admin/installations", `{"app_id":`+strconv.FormatInt(id, 10)+`,"repositories":["user2/repo1"]}`).Code)

	// X13-46: the approval and organisation install routes refuse a token caller as well and change nothing
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	u1 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	userInst, _, err := slithub_apps.Install(ctx, u2, id, slithub_apps.Account{User: u2}, []string{"repo1"})
	require.NoError(t, err)
	orgInst, _, err := slithub_apps.Install(ctx, u2, id, slithub_apps.Account{User: org3}, []string{"repo3"})
	require.NoError(t, err)
	instInst, _, err := slithub_apps.Install(ctx, u1, id, slithub_apps.Account{}, []string{"user2/repo1"})
	require.NoError(t, err)
	pending := apps_model.Encode(apps_model.Permissions{"contents": "write"})
	for _, i := range []*apps_model.Installation{userInst, orgInst, instInst} {
		_, err := db.GetEngine(ctx).ID(i.ID).Cols("pending_permissions").Update(&apps_model.Installation{PendingPermissions: pending})
		require.NoError(t, err)
	}
	req := &apps_model.Request{AppID: id, OrgID: 3, RequesterID: 4, RepoIDs: "[32]", Status: apps_model.StatusPending}
	require.NoError(t, db.Insert(ctx, req))
	insts, err := db.GetEngine(ctx).Count(new(apps_model.Installation))
	require.NoError(t, err)
	instRepos, err := db.GetEngine(ctx).Count(new(apps_model.InstallationRepo))
	require.NoError(t, err)
	sid := func(i int64) string { return strconv.FormatInt(i, 10) }
	for _, c := range []struct{ token, path, body string }{
		{tok, "/user/installations/" + sid(userInst.ID) + "/permissions/approve", ""},
		{tok, "/orgs/org3/installations", `{"app_id":` + sid(id) + `,"repositories":["repo21"]}`},
		{tok, "/orgs/org3/installations/" + sid(orgInst.ID) + "/permissions/approve", ""},
		{tok, "/orgs/org3/installation_requests/" + sid(req.ID) + "/approve", ""},
		{admin, "/admin/installations/" + sid(instInst.ID) + "/permissions/approve", ""},
	} {
		assert.Equal(t, http.StatusUnauthorized, call(t, r, c.token, http.MethodPost, c.path, c.body).Code, c.path)
	}
	for _, i := range []*apps_model.Installation{userInst, orgInst, instInst} {
		assert.Equal(t, pending, unittest.AssertExistsAndLoadBean(t, &apps_model.Installation{ID: i.ID}).PendingPermissions)
	}
	assert.Equal(t, apps_model.StatusPending, unittest.AssertExistsAndLoadBean(t, &apps_model.Request{ID: req.ID}).Status)
	n, err := db.GetEngine(ctx).Count(new(apps_model.Installation))
	require.NoError(t, err)
	assert.Equal(t, insts, n)
	n, err = db.GetEngine(ctx).Count(new(apps_model.InstallationRepo))
	require.NoError(t, err)
	assert.Equal(t, instRepos, n)
}

// TestTokenAsBasicPasswordRefused: contract X12c 4.1: a token sent as the Basic
// password does not pass the app credential routes; the password does.
func TestTokenAsBasicPasswordRefused(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	resp := callBasic(t, r, "user2", "password", http.MethodPost, "/user/apps", `{"name":"x12c-app2","default_permissions":{"contents":"read"},"visibility":"public"}`)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	id := createdID(t, resp.Body.Bytes())
	app := "/apps/" + strconv.FormatInt(id, 10)
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)

	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", tok, http.MethodPost, app+"/keys", "").Code)
	assert.Zero(t, keyCount(t, id))
	resp = callBasic(t, r, "user2", "password", http.MethodPost, app+"/keys", "")
	assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assert.Equal(t, 1, keyCount(t, id))

	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", tok, http.MethodPatch, app, `{"description":"x"}`).Code)
	got := unittest.AssertExistsAndLoadBean(t, &apps_model.App{ID: id})
	assert.Empty(t, got.Description)
}

// TestTokenWithoutContentsReadsNoCode: contract X12c 4.4 (X12a-13, D-98, BR-API-04-002): a token whose app permission
// set lacks contents is refused on code routes by upstream's repository scope category.
func TestTokenWithoutContentsReadsNoCode(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	noCode := newToken(t, 2, auth_model.AccessTokenScope(slithub_apps.Scope(apps_model.Permissions{"metadata": "read", "issues": "read"})))
	for _, p := range []string{"/repos/user2/repo1", "/repos/user2/repo1/contents/README.md", "/repos/user2/repo1/raw/README.md", "/repos/user2/repo1/archive/master.zip"} {
		assert.Equal(t, http.StatusForbidden, call(t, r, noCode, http.MethodGet, p, "").Code, p)
	}
	assert.Equal(t, http.StatusOK, call(t, r, noCode, http.MethodGet, "/repos/user2/repo1/issues", "").Code)
	code := newToken(t, 2, auth_model.AccessTokenScope(slithub_apps.Scope(apps_model.Permissions{"metadata": "read", "contents": "read"})))
	assert.Equal(t, http.StatusOK, call(t, r, code, http.MethodGet, "/repos/user2/repo1", "").Code)
}

// TestMintRouteIPLimit (X13-29): the mint route counts requests per client address before the JWT is read.
func TestMintRouteIPLimit(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	mint := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/app/installations/1/access_tokens", strings.NewReader(`{}`))
		reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
		defer reqDone()
		req = req.WithContext(reqCtx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-App-Jwt", "not-a-jwt")
		resp := httptest.NewRecorder()
		r.ServeHTTP(resp, req)
		return resp
	}
	// the window store is per process: allow exactly one more request from this address
	u, _ := slithub_ratelimit.Peek("app_mint", slithub_ratelimit.ClientKey(nil, httptest.NewRequest(http.MethodGet, "/", nil).RemoteAddr))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAppMintLimit, Value: u.Used + 1}})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88
	assert.Equal(t, http.StatusUnauthorized, mint().Code)
	resp := mint()
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.NotEmpty(t, resp.Header().Get("Retry-After"))
	assert.Contains(t, resp.Body.String(), "rule ratelimit.app_mint: too many requests")
}

// TestAppRoutesNeedUserScope (X13-36c): a token without the user scope is refused on each apps route.
func TestAppRoutesNeedUserScope(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	resp := callBasic(t, r, "user2", "password", http.MethodPost, "/user/apps", `{"name":"x13c-scope","default_permissions":{"contents":"read"},"visibility":"public"}`)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	app := "/apps/" + strconv.FormatInt(createdID(t, resp.Body.Bytes()), 10)
	repoOnly := newToken(t, 2, auth_model.AccessTokenScopeReadRepository)
	for _, p := range []string{"/user/apps", "/user/installations", app, app + "/keys"} {
		assert.Equal(t, http.StatusForbidden, call(t, r, repoOnly, http.MethodGet, p, "").Code, p)
	}
}
