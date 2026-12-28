// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const restrictedScope = "write:user,write:repository,write:organization,write:package,read:issue"

// restrictedToken mints a token of user2 restricted to ownerID and repoIDs; its value goes only into request headers.
func restrictedToken(t *testing.T, name string, ownerID int64, repoIDs ...int64) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: 2, Name: name, Scope: restrictedScope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: tok.ID, OwnerID: ownerID, RepoIDs: repoIDs}))
	return tok
}

func countRows(t *testing.T, table, col string) int64 {
	n, err := db.GetEngine(t.Context()).Table(table).Where(col+" = ?", 2).Count()
	require.NoError(t, err)
	return n
}

// TestRestrictedTokenCannotMintToken: BR-IAM-05-003 a restricted token used as the basic password cannot mint an
// unrestricted token (contract X11a section 4.3).
func TestRestrictedTokenCannotMintToken(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-r", 2, 1)
	resp := callBasic(t, r, "user2", tok.Token, http.MethodPost, "/users/user2/tokens", `{"name":"x11a-child","scopes":["read:repository"]}`)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{Name: "x11a-child"})
}

// TestRestrictedTokenCannotChangeRestriction: BR-IAM-05-003 a restricted token cannot widen its own restriction.
func TestRestrictedTokenCannotChangeRestriction(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true)) // X15-07 precondition of the password control
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-r", 2, 1)
	path := "/users/user2/tokens/" + strconv.FormatInt(tok.ID, 10) + "/restriction"
	resp := callBasic(t, r, "user2", tok.Token, http.MethodPut, path, `{"owner":"user2"}`)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule restriction", "refused by the restriction, not by the token-as-password guard")
	got, err := tokenscope.GetRestriction(t.Context(), tok.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, got.RepoIDs)

	// X15-07 (A-137, A-154): the control signs in with the password; an unrestricted token as the password meets
	// the X13b guard (A-145, 401).
	resp = callBasic(t, r, "user2", "password", http.MethodPut, path, `{"owner":"user2"}`)
	assert.Equal(t, http.StatusOK, resp.Code, "the password (control): %s", resp.Body.String())
	free := newToken(t, 2, auth_model.AccessTokenScopeAll)
	resp = callBasic(t, r, "user2", free, http.MethodPut, path, `{"owner":"user2"}`)
	assert.Equal(t, http.StatusUnauthorized, resp.Code, "an unrestricted token as the password: %s", resp.Body.String())
}

// TestRestrictedTokenCannotAddKeyOrApp: BR-IAM-05-003 a restricted token cannot add an SSH key, a GPG key or an OAuth
// application.
func TestRestrictedTokenCannotAddKeyOrApp(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-r", 2, 1)
	keys, apps := countRows(t, "public_key", "owner_id"), countRows(t, "oauth2_application", "uid")
	key := `{"title":"x11a","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJoHZsfPmGTMtc1QBEkUuZrGUBl6vE1mBmD1Z1IH5hJb x11a"}`
	assert.Equal(t, http.StatusForbidden, call(t, r, tok.Token, http.MethodPost, "/user/keys", key).Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, tok.Token, http.MethodPost, "/user/applications/oauth2", `{"name":"x11a","redirect_uris":["https://rx.invalid/cb"]}`).Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, tok.Token, http.MethodPost, "/user/gpg_keys", `{"armored_public_key":"x"}`).Code)
	assert.Equal(t, keys, countRows(t, "public_key", "owner_id"))
	assert.Equal(t, apps, countRows(t, "oauth2_application", "uid"))
}

// TestRefuseRestrictedCredentialOnTargetedRoutes: the gate admits /orgs/{org}; the credential middleware refuses the
// creation of a group token and of a service account token before the handler runs.
func TestRefuseRestrictedCredentialOnTargetedRoutes(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-o", 3)
	assert.Equal(t, http.StatusForbidden, callBasic(t, r, "user2", tok.Token, http.MethodPost, "/orgs/org3/access_tokens", `{"name":"x11a","role":"reporter"}`).Code)
	// adv[3]: the service account exists, so the 403 is the credential middleware's, not a missing account's
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}) // service_account.owner_create is off by default
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	_, err := slithub_token.CreateServiceAccount(t.Context(), admin, slithub_token.CreateServiceAccountOptions{Name: "x11b-sa", Level: serviceaccount.LevelOrg, Org: "org3"})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, callBasic(t, r, "user2", tok.Token, http.MethodPost, "/orgs/org3/service_accounts/x11b-sa/tokens", `{"name":"x11a","scopes":["read:repository"]}`).Code)
}

// TestRestrictedTokenRouteGate: BR-IAM-05-003 #2 (contract X11a section 4.7): a restricted token passes only the
// routes that check their target or serve the token's own identity.
func TestRestrictedTokenRouteGate(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-g", 2, 1)
	cases := []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "/repos/issues/search?q=x", http.StatusForbidden},
		{http.MethodGet, "/repos/search", http.StatusForbidden},
		{http.MethodGet, "/notifications", http.StatusForbidden},
		{http.MethodGet, "/user/repos", http.StatusForbidden},
		{http.MethodGet, "/users/user2/repos", http.StatusForbidden},
		{http.MethodGet, "/orgs", http.StatusForbidden},
		{http.MethodPost, "/markdown", http.StatusForbidden},
		{http.MethodGet, "/user", http.StatusOK},
		{http.MethodGet, "/version", http.StatusOK},
		{http.MethodGet, "/repos/user2/repo1", http.StatusOK},
		{http.MethodGet, "/repositories/1", http.StatusOK},
		{http.MethodGet, "/repositories/2", http.StatusNotFound},
	}
	for _, c := range cases {
		body := ""
		if c.method == http.MethodPost {
			body = `{"text":"x"}`
		}
		assert.Equal(t, c.code, call(t, r, tok.Token, c.method, c.path, body).Code, "%s %s", c.method, c.path)
	}
	free := newToken(t, 2, auth_model.AccessTokenScopeAll)
	// the control runs on the issue search with the database indexer (X13-36c; pattern of modules/indexer/issues)
	t.Cleanup(test.MockVariableValue(&setting.Indexer.IssueType, "db"))
	issue_indexer.InitIssueIndexer(true)
	assert.Equal(t, http.StatusOK, call(t, r, free, http.MethodGet, "/repos/issues/search?q=x", "").Code, "unrestricted (control)")
}

// TestRestrictedTokenPackageOwner: package routes check the package owner against the restriction (404 outside).
func TestRestrictedTokenPackageOwner(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	tok := restrictedToken(t, "x11a-p", 2)
	assert.Equal(t, http.StatusNotFound, call(t, r, tok.Token, http.MethodGet, "/packages/org3", "").Code)
	assert.Equal(t, http.StatusOK, call(t, r, tok.Token, http.MethodGet, "/packages/user2", "").Code)
	free := newToken(t, 2, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusOK, call(t, r, free, http.MethodGet, "/packages/org3", "").Code)
	assert.Equal(t, http.StatusOK, call(t, r, free, http.MethodGet, "/packages/user2", "").Code)
}

// TestBlockedTokenHidesPrivateOrg (X11-14): a blocked token that cannot see a private organisation gets 404, not the
// policy 401 that names the organisation.
func TestBlockedTokenHidesPrivateOrg(t *testing.T) {
	prepareAuditDB(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	org := newOrg(t, admin, "x11b-hidden", structs.VisibleTypePrivate)
	_, err := slithub_setting.Set(ctx, admin, slithub_setting.ScopeOfOrg(org.AsUser()), registry.KeyTokenPolicyPersonal, registry.TokenPolicyBlocked)
	require.NoError(t, err)
	r := apiv1.Routes()

	resp := call(t, r, newToken(t, 4, auth_model.AccessTokenScopeReadOrganization), http.MethodGet, "/orgs/x11b-hidden", "")
	assert.Equal(t, http.StatusNotFound, resp.Code)
	assert.NotContains(t, resp.Body.String(), "x11b-hidden")

	resp = call(t, r, newToken(t, 1, auth_model.AccessTokenScopeReadOrganization), http.MethodGet, "/orgs/x11b-hidden", "")
	assert.Equal(t, http.StatusUnauthorized, resp.Code)
	assert.Contains(t, resp.Body.String(), "token: rule token_policy: personal access tokens are blocked for x11b-hidden")
}
