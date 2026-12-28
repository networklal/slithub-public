// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-IAM-04-001

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x24Answer is status and body with the asked name taken out, so that two names can be compared (a number stays).
func x24Answer(t *testing.T, r *web.Router, token, method, path, name, body string) string {
	resp := call(t, r, token, method, strings.ReplaceAll(path, "{name}", name), body)
	got := resp.Body.String()
	if _, err := strconv.Atoi(name); err != nil {
		got = strings.ReplaceAll(got, name, "{name}")
	}
	return strconv.Itoa(resp.Code) + " " + got
}

// TestX24SSHKeyByNumber: contract X24 item 5: a key is read only by its owner and an administrator.
func TestX24SSHKeyByNumber(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	key := &asymkey_model.PublicKey{OwnerID: 2, Name: "x24-key", Fingerprint: "SHA256:x24", Content: "ssh-ed25519 AAAAx24", Mode: perm.AccessModeWrite, Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(t.Context(), key))
	stranger := newToken(t, 5, auth_model.AccessTokenScopeAll)
	path := "/user/keys/{name}"
	refused := x24Answer(t, r, stranger, "GET", path, strconv.FormatInt(key.ID, 10), "")
	assert.True(t, strings.HasPrefix(refused, "404 "), refused)
	assert.NotContains(t, refused, "x24-key")
	assert.Equal(t, x24Answer(t, r, stranger, "GET", path, "999999", ""), refused)

	for _, uid := range []int64{2, 1} {
		resp := call(t, r, newToken(t, uid, auth_model.AccessTokenScopeAll), "GET", "/user/keys/"+strconv.FormatInt(key.ID, 10), "")
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		assert.Contains(t, resp.Body.String(), "x24-key")
	}
}

// TestX24FollowHidden: contract X24 item 6: following a private user or organisation the doer may not see answers
// like a missing name.
func TestX24FollowHidden(t *testing.T) {
	prepareAuditDB(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, "x24-follow", structs.VisibleTypePrivate)
	r := apiv1.Routes()
	stranger := newToken(t, 5, auth_model.AccessTokenScopeAll)
	path := "/user/following/{name}"
	missing := x24Answer(t, r, stranger, "PUT", path, "x24-missing", "")
	assert.True(t, strings.HasPrefix(missing, "404 "), missing)
	for _, name := range []string{"user31", org.Name} {
		assert.Equal(t, missing, x24Answer(t, r, stranger, "PUT", path, name, ""), name)
		target, err := user_model.GetUserByName(t.Context(), name)
		require.NoError(t, err)
		unittest.AssertNotExistsBean(t, &user_model.Follow{UserID: 5, FollowID: target.ID})
	}
	assert.Equal(t, http.StatusNoContent, call(t, r, stranger, "PUT", "/user/following/user2", "").Code)
	assert.Equal(t, http.StatusNoContent, call(t, r, newToken(t, 2, auth_model.AccessTokenScopeAll), "PUT", "/user/following/"+org.Name, "").Code)
}

// x24OrgReads compares the reads below a private organisation: strangers get the answer of a missing organisation,
// a member reads them.
func x24OrgReads(t *testing.T, orgName string, paths func(r *web.Router, owner string) []string) {
	prepareAuditDB(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, orgName, structs.VisibleTypePrivate)
	require.NoError(t, organization.AddOrgUser(t.Context(), org.ID, 4))
	r := apiv1.Routes()
	stranger := newToken(t, 5, auth_model.AccessTokenScopeAll)
	member := newToken(t, 4, auth_model.AccessTokenScopeAll)
	ownerToken := newToken(t, 2, auth_model.AccessTokenScopeAll)
	for _, p := range paths(r, ownerToken) {
		refused := x24Answer(t, r, stranger, "GET", "/orgs/{name}"+p, org.Name, "")
		assert.True(t, strings.HasPrefix(refused, "404 "), "%s: %s", p, refused)
		assert.Equal(t, x24Answer(t, r, stranger, "GET", "/orgs/{name}"+p, "x24-missing", ""), refused, p)
		for who, token := range map[string]string{"member": member, "owner": ownerToken} {
			resp := call(t, r, token, "GET", "/orgs/"+org.Name+p, "")
			want := http.StatusOK
			if who == "member" && strings.HasSuffix(p, "/assignments") {
				want = http.StatusForbidden // a member sees the organisation; the list needs the right to assign roles
			}
			assert.Equal(t, want, resp.Code, "%s %s: %s", who, p, resp.Body.String())
		}
	}
}

// TestX24SharePolicyHidden: contract X24 item 7.
func TestX24SharePolicyHidden(t *testing.T) {
	x24OrgReads(t, "x24-share", func(*web.Router, string) []string { return []string{"/share_policy"} })
}

// TestX24OrgRolesHidden: contract X24 item 8.
func TestX24OrgRolesHidden(t *testing.T) {
	x24OrgReads(t, "x24-roles", func(r *web.Router, owner string) []string {
		resp := call(t, r, owner, "POST", "/orgs/x24-roles/roles", `{"name":"x24-role","base_role":"reporter"}`)
		require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
		role := "/roles/" + strconv.FormatInt(createdID(t, resp.Body.Bytes()), 10)
		return []string{"/roles", role, role + "/assignments"}
	})
}

// TestX24TopicSearchReadableOnly: contract X24 item 9, API: user2/repo1 is public, user2/repo2 private.
func TestX24TopicSearchReadableOnly(t *testing.T) {
	prepareAuditDB(t)
	// a restricted user reads public repositories only where pages do not need sign-in
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	for repoID, names := range map[int64][]string{1: {"x24-both"}, 2: {"x24-both", "x24-private"}} {
		for _, name := range names {
			_, err := repo_model.AddTopic(t.Context(), repoID, name)
			require.NoError(t, err)
		}
	}
	r := apiv1.Routes()
	all := map[string]int{"x24-both": 2, "x24-private": 1}
	for _, c := range []struct {
		who   string
		uid   int64
		scope auth_model.AccessTokenScope
		want  map[string]int
	}{
		{"stranger", 5, auth_model.AccessTokenScopeAll, map[string]int{"x24-both": 1}},
		{"restricted", 29, auth_model.AccessTokenScopeAll, map[string]int{}},
		{"reader", 2, auth_model.AccessTokenScopeAll, all},
		{"administrator", 1, auth_model.AccessTokenScopeAll, all},
		{"public-only", 2, "public-only,read:repository", map[string]int{"x24-both": 1}},
	} {
		resp := call(t, r, newToken(t, c.uid, c.scope), "GET", "/topics/search?q=x24", "")
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var got struct {
			Topics []*structs.TopicResponse `json:"topics"`
		}
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
		counts := map[string]int{}
		for _, topic := range got.Topics {
			counts[topic.Name] = topic.RepoCount
		}
		assert.Equal(t, c.want, counts, c.who)
		assert.Equal(t, strconv.Itoa(len(c.want)), resp.Header().Get("X-Total-Count"), c.who)
	}
}

// TestX24ForeignOAuthAppNotFound: contract X24 item 10, API: another user's application answers like a missing one.
func TestX24ForeignOAuthAppNotFound(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	app := unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1})
	stranger := newToken(t, 5, auth_model.AccessTokenScopeAll)
	body := `{"name":"x24","redirect_uris":["https://x24.example.org/cb"],"confidential_client":true}`
	path := "/user/applications/oauth2/{name}"
	refused := x24Answer(t, r, stranger, "PATCH", path, strconv.FormatInt(app.ID, 10), body)
	assert.True(t, strings.HasPrefix(refused, "404 "), refused)
	assert.Equal(t, x24Answer(t, r, stranger, "PATCH", path, "999999", body), refused)
	assert.Equal(t, app.Name, unittest.AssertExistsAndLoadBean(t, &auth_model.OAuth2Application{ID: 1}).Name)
	resp := call(t, r, newToken(t, app.UID, auth_model.AccessTokenScopeAll), "PATCH", strings.ReplaceAll(path, "{name}", "1"), body)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}
