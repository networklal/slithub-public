// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-05-003

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	lfs_module "gitea.dev/modules/lfs"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x11bNoSignInLimit turns the sign-in limit and the protected-POST limit of /user/login off for the test (A-33):
// earlier tests of the package spend the buckets of the shared test address; the returned func restores the
// defaults (defer it).
func x11bNoSignInLimit(t *testing.T) func() {
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	values := map[string]any{registry.KeyRatelimitSignInPerMinute: int64(0), registry.KeyRatelimitProtectedPaths: "/x11b-none"}
	for key, v := range values {
		_, err := slithub_setting.Set(t.Context(), admin, slithub_setting.ScopeInstance(), key, v)
		require.NoError(t, err)
	}
	return func() {
		for key := range values {
			assert.NoError(t, slithub_setting.Unset(context.Background(), admin, slithub_setting.ScopeInstance(), key))
		}
	}
}

// TestSlithubAdminUserClassAfterUpdate (X11-12, BR-IAM-04-026): a form that UpdateUser refuses changes no class.
func TestSlithubAdminUserClassAfterUpdate(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	t.Cleanup(func() {
		_, err := slithub_userclass_model.DeleteRow(context.Background(), 5)
		require.NoError(t, err)
	})
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	defer x11bNoSignInLimit(t)()
	session := x10bAdminSession(t)
	u5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	u5.LoginType = auth_model.LDAP
	require.NoError(t, user_model.UpdateUserCols(t.Context(), u5, "login_type"))
	form := map[string]string{"user_name": u5.Name, "login_name": u5.LoginName, "login_type": "0-0", "email": u5.Email, "slithub_auditor": "on", "user_type": "Bot"}
	resp := session.MakeRequest(t, NewRequestWithValues(t, "POST", "/-/admin/users/5/edit", form), http.StatusSeeOther)
	assert.Equal(t, "/-/admin/users/5", resp.Header().Get("Location"))
	flash := session.GetCookieFlashMessage()
	require.NotNil(t, flash)
	assert.Contains(t, flash.ErrorMsg, "bot user must use local authentication")
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}).IsIndividual())
	class, err := slithub_userclass_model.GetClass(t.Context(), 5)
	require.NoError(t, err)
	assert.NotEqual(t, slithub_userclass_model.ClassAuditor, class, "a refused form changes no class")

	u5.LoginType = 0
	require.NoError(t, user_model.UpdateUserCols(t.Context(), u5, "login_type"))
	delete(form, "user_type")
	session.MakeRequest(t, NewRequestWithValues(t, "POST", "/-/admin/users/5/edit", form), http.StatusSeeOther)
	class, err = slithub_userclass_model.GetClass(t.Context(), 5)
	require.NoError(t, err)
	assert.Equal(t, slithub_userclass_model.ClassAuditor, class)
}

// TestSlithubRestrictedTokenLFSRefusal (X11-17, BR-IAM-05-003): the LFS refusal of a restricted token is LFS JSON.
func TestSlithubRestrictedTokenLFSRefusal(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	tok := x11aToken(t, "x11b-lfs", 2, 2)
	body := `{"operation":"download","objects":[{"oid":"fb8f7d8435968c4f82a726a92395be4d16f2f63116caf36c8ad35c60831ab041","size":1}]}`
	req := NewRequestWithBody(t, "POST", "/user2/repo1.git/info/lfs/objects/batch", strings.NewReader(body)).AddBasicAuth("user2", tok.Token)
	req.Header.Set("Accept", lfs_module.AcceptHeader)
	req.Header.Set("Content-Type", lfs_module.MediaType)
	resp := MakeRequest(t, req, http.StatusUnauthorized) // slithub: BR-ADMIN-08-010
	assert.Equal(t, lfs_module.MediaType, resp.Header().Get("Content-Type"))
	var er lfs_module.ErrorResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &er))
	assert.NotEmpty(t, er.Message)
}

// TestSlithubRestrictedTokenContainerCatalog (adv[1], A-132, BR-IAM-05-003): a restricted token cannot list the
// container catalog.
func TestSlithubRestrictedTokenContainerCatalog(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	restricted := x11aToken(t, "x11b-cat-r", 2)
	free := x11aToken(t, "x11b-cat-f", 0)
	resp := MakeRequest(t, NewRequest(t, "GET", "/v2/_catalog").AddBasicAuth("user2", restricted.Token), http.StatusForbidden)
	var out struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
	require.NotEmpty(t, out.Errors)
	assert.Equal(t, "DENIED", out.Errors[0].Code)
	MakeRequest(t, NewRequest(t, "GET", "/v2/_catalog").AddBasicAuth("user2", free.Token), http.StatusOK)
}

// TestSlithubListedProviderProfileSave: S27 a listed-provider user saving profile settings keeps is_restricted false in
// the database (Effective's copy is never written).
func TestSlithubListedProviderProfileSave(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	ctx := t.Context()
	defer x11bNoSignInLimit(t)()
	session := loginUser(t, "user5") // before the link: the federated password block refuses a linked account's password
	_, err := db.GetEngine(ctx).Table("login_source").Insert(map[string]any{
		"id": 9101, "type": int(auth_model.OAuth2), "name": "x11b-listed", "is_active": true, "is_sync_enabled": false, "cfg": "{}", "created_unix": 0, "updated_unix": 0,
	})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x11b-5", UserID: 5, LoginSourceID: 9101}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	_, err = slithub_setting.Set(ctx, admin, slithub_setting.ScopeInstance(), registry.KeyUserclassExternalSources, "x11b-listed")
	require.NoError(t, err)
	defer func() {
		_ = slithub_setting.Unset(t.Context(), admin, slithub_setting.ScopeInstance(), registry.KeyUserclassExternalSources)
	}()

	session.MakeRequest(t, NewRequestWithValues(t, "POST", "/user/settings", map[string]string{
		"name": "user5", "full_name": "User Five X11b", "email": "user5@example.com", "language": "en-US",
	}), http.StatusSeeOther)
	u5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	assert.Equal(t, "User Five X11b", u5.FullName)
	assert.False(t, u5.IsRestricted)
}

// TestSlithubGitTokenReadFromService (X12-07, BR-IAM-05-008 #1, #3): Git over HTTPS takes read or write from the
// service of httpBase: upload-pack and upload-archive read, receive-pack writes.
func TestSlithubGitTokenReadFromService(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	ctx := t.Context()
	user1 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	type gitCall struct {
		method, path, contentType string
	}
	calls := func(repo string) []gitCall {
		base := "/user2/" + repo + ".git"
		return []gitCall{
			{"GET", base + "/info/refs?service=git-upload-pack", ""},
			{"POST", base + "/git-upload-pack", "application/x-git-upload-pack-request"},
			{"POST", base + "/git-upload-archive", "application/x-git-upload-archive-request"},
			{"GET", base + "/info/refs?service=git-receive-pack", ""},
			{"POST", base + "/git-receive-pack", "application/x-git-receive-pack-request"},
		}
	}
	do := func(c gitCall, login, token string) *httptest.ResponseRecorder {
		var req *RequestWrapper
		if c.method == "POST" {
			req = NewRequestWithBody(t, c.method, c.path, strings.NewReader("0000"))
			req.Header.Set("Content-Type", c.contentType)
		} else {
			req = NewRequest(t, c.method, c.path)
		}
		return MakeRequest(t, req.AddBasicAuth(login, token), NoExpectedStatus)
	}

	t.Run("personal token under a blocked instance policy", func(t *testing.T) {
		_, err := slithub_setting.Set(ctx, user1, slithub_setting.ScopeInstance(), registry.KeyTokenPolicyPersonal, registry.TokenPolicyBlocked)
		require.NoError(t, err)
		t.Cleanup(func() {
			assert.NoError(t, slithub_setting.Unset(context.Background(), user1, slithub_setting.ScopeInstance(), registry.KeyTokenPolicyPersonal))
		})
		tok := &auth_model.AccessToken{UID: 2, Name: "x12-git-read", Scope: "write:repository"}
		require.NoError(t, auth_model.NewAccessToken(ctx, tok))
		c := calls("repo1")
		assert.Equal(t, http.StatusOK, do(c[0], user2.Name, tok.Token).Code)
		assert.Equal(t, http.StatusOK, do(c[1], user2.Name, tok.Token).Code)
		code := do(c[2], user2.Name, tok.Token).Code
		assert.NotEqual(t, http.StatusUnauthorized, code, "upload-archive is a read")
		assert.NotEqual(t, http.StatusNotFound, code)
		for _, w := range c[3:] {
			resp := do(w, user2.Name, tok.Token)
			assert.Equal(t, http.StatusUnauthorized, resp.Code, w.path)
			assert.Contains(t, resp.Body.String(), "token_policy", w.path)
		}
	})

	t.Run("read-only project token", func(t *testing.T) {
		repo2 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
		in30 := time.Now().Add(30 * 24 * time.Hour)
		res, err := slithub_credential.CreateResourceToken(ctx, user2, slithub_token.ResourceTokenOptions{
			Kind: tokenscope.KindProject, Repo: repo2, Name: "x12git", Role: tokenscope.RoleReporter, ExpiresAt: &in30,
		})
		require.NoError(t, err)
		c := calls("repo2")
		assert.Equal(t, http.StatusOK, do(c[0], res.Bot.Name, res.Token.Token).Code)
		assert.Equal(t, http.StatusOK, do(c[1], res.Bot.Name, res.Token.Token).Code)
		code := do(c[2], res.Bot.Name, res.Token.Token).Code
		assert.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound}, code, "upload-archive is a read")
		assert.Equal(t, http.StatusForbidden, do(c[3], res.Bot.Name, res.Token.Token).Code)
		assert.Equal(t, http.StatusForbidden, do(c[4], res.Bot.Name, res.Token.Token).Code)
	})

	t.Run("token without access to the repository", func(t *testing.T) {
		tok := &auth_model.AccessToken{UID: 4, Name: "x12-git-none", Scope: "write:repository"}
		require.NoError(t, auth_model.NewAccessToken(ctx, tok))
		u4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
		for _, c := range calls("repo2") {
			assert.Equal(t, http.StatusNotFound, do(c, u4.Name, tok.Token).Code, c.path)
		}
	})
}
