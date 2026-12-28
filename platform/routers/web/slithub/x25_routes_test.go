// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-ADMIN-08-010

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/routers/common"
	web_routers "gitea.dev/routers/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const x25Refs = "/info/refs?service=git-upload-pack"

// x25Router mounts the web routes behind the protocol middlewares, as routers/init.go does. The routes read the
// settings when they are built.
func x25Router() *web.Router {
	r := web.NewRouter()
	r.BeforeRouting(common.ProtocolMiddlewares()...)
	r.Mount("/", web_routers.Routes())
	return r
}

// x25AllowPasswords turns on what the test settings leave off: Basic authentication and the password form.
func x25AllowPasswords(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	t.Cleanup(test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, true))
}

// x25Do sends one request through h; user "" sends no credential.
func x25Do(h http.Handler, method, target, user, password string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	for _, e := range edit {
		e(req)
	}
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	return resp
}

// x25Answer is status, headers (without cookies and request number) and body: the "same answer" of the contract.
func x25Answer(resp *httptest.ResponseRecorder) (int, http.Header, string) {
	header := resp.Header().Clone()
	header.Del("Set-Cookie")
	header.Del("X-Request-Id")
	return resp.Code, header, resp.Body.String()
}

func x25Same(t *testing.T, want, got *httptest.ResponseRecorder, msg string) {
	t.Helper()
	wantCode, wantHeader, wantBody := x25Answer(want)
	code, header, body := x25Answer(got)
	assert.Equal(t, wantCode, code, msg)
	assert.Equal(t, wantHeader, header, msg)
	assert.Equal(t, wantBody, body, msg)
}

// TestX25GitAsksSignInFirst: contract X25 item 1: where sign-in is required, a Git address asks for it before any
// lookup.
func TestX25GitAsksSignInFirst(t *testing.T) {
	unittest.PrepareTestEnv(t)
	_, err := db.GetEngine(t.Context()).ID(16).Cols("is_archived").Update(&repo_model.Repository{IsArchived: true})
	require.NoError(t, err)
	get := [][2]string{{http.MethodGet, x25Refs}, {http.MethodPost, "/git-upload-pack"}, {http.MethodOptions, x25Refs}}
	t.Run("refused", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
		h := x25Router()
		for _, m := range get {
			missing := x25Do(h, m[0], "/x25-missing/repo1.git"+m[1], "", "")
			assert.Equal(t, http.StatusUnauthorized, missing.Code, m[0])
			assert.NotEmpty(t, missing.Header().Get("WWW-Authenticate"), m[0])
			// private owner, public owner, renamed account, renamed repository, private repository, archived repository
			for _, path := range []string{"/user31/repo1", "/user2/repo1", "/olduser2/repo1", "/user2/oldrepo1", "/user2/repo2", "/user2/repo16"} {
				x25Same(t, missing, x25Do(h, m[0], path+".git"+m[1], "", ""), m[0]+" "+path)
			}
		}
	})
	t.Run("preflight", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
		defer test.MockVariableValue(&setting.Repository.AccessControlAllowOrigin, "http://x25.example")()
		resp := x25Do(x25Router(), http.MethodOptions, "/x25-missing/repo1.git"+x25Refs, "", "", func(r *http.Request) {
			r.Header.Set("Origin", "http://x25.example")
			r.Header.Set("Access-Control-Request-Method", http.MethodGet)
		})
		assert.Equal(t, http.StatusOK, resp.Code)
	})
	t.Run("allowed", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, false)()
		assert.Equal(t, http.StatusOK, x25Do(x25Router(), http.MethodGet, "/user2/repo1.git"+x25Refs, "", "").Code)
	})
}

// x25Token creates a personal access token of userID.
func x25Token(t *testing.T, userID int64) (string, string) {
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})
	token := &auth_model.AccessToken{UID: userID, Name: "x25-token", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), token))
	return u.Name, token.Token
}

// TestX25GitOldOwnerServed: contract X25 item 1: an old account name is served in place to a reader, and every other
// caller gets the answer of a missing name.
func TestX25GitOldOwnerServed(t *testing.T) {
	unittest.PrepareTestEnv(t)
	x25AllowPasswords(t)
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	h := x25Router()
	for _, repo := range []string{"repo1", "repo2"} {
		resp := x25Do(h, http.MethodGet, "/olduser2/"+repo+".git"+x25Refs, "user2", "password")
		assert.Equal(t, http.StatusOK, resp.Code, repo)
	}
	missing := x25Do(h, http.MethodGet, "/x25-missing/repo2.git"+x25Refs, "user5", "password")
	assert.Equal(t, http.StatusNotFound, missing.Code)
	assert.Equal(t, "Repository not found", missing.Body.String())
	x25Same(t, missing, x25Do(h, http.MethodGet, "/olduser2/repo2.git"+x25Refs, "user5", "password"), "stranger")

	// R7: the private organisation 23 was renamed and blocks personal tokens
	require.NoError(t, db.Insert(t.Context(), &user_model.Redirect{LowerName: "x25-oldorg", RedirectUserID: 23}))
	stranger, strangerToken := x25Token(t, 8)
	member, memberToken := x25Token(t, 5)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 23, Key: registry.KeyTokenPolicyPersonal, Value: registry.TokenPolicyBlocked}})
	for _, service := range []string{"git-upload-pack", "git-receive-pack"} {
		suffix := ".git/info/refs?service=" + service
		absent := x25Do(h, http.MethodGet, "/x25-oldorg/x25-missing"+suffix, stranger, strangerToken)
		assert.Equal(t, http.StatusNotFound, absent.Code, service)
		for _, repo := range []string{"private_repo_on_private_org", "public_repo_on_private_org"} {
			resp := x25Do(h, http.MethodGet, "/x25-oldorg/"+repo+suffix, stranger, strangerToken)
			x25Same(t, absent, resp, service+" "+repo)
			assert.NotContains(t, resp.Body.String(), "privated_org", service)
		}
	}
	resp := x25Do(h, http.MethodGet, "/x25-oldorg/public_repo_on_private_org.git/info/refs?service=git-receive-pack", member, memberToken)
	assert.Equal(t, http.StatusUnauthorized, resp.Code, "a member")
	assert.Contains(t, resp.Body.String(), "privated_org")
}

// TestX25MovedGroupPath: contract X25 item 4: Git serves the old path of a moved group, a page redirects a reader, and
// go-get and the 404 page look like a missing path.
func TestX25MovedGroupPath(t *testing.T) {
	unittest.PrepareTestEnv(t)
	x25AllowPasswords(t)
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	// organisations 3 (public) and 23 (private) left organisation 17, which still has a subgroup
	grouptree.Replace(
		[]grouptree.Node{{OrgID: 7, ParentID: 17, Segment: "x25kid", Depth: 2}},
		map[int64]string{17: "org17", 3: "org3", 23: "privated_org"},
		[]grouptree.Redirect{{LowerOldPath: "org17/x25old", OrgID: 3}, {LowerOldPath: "org17/x25hidden", OrgID: 23}})
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	h := x25Router()

	old := "/org17/x25old/repo3"
	assert.Equal(t, http.StatusUnauthorized, x25Do(h, http.MethodGet, old+".git"+x25Refs, "", "").Code)
	served := x25Do(h, http.MethodGet, old+".git"+x25Refs, "user2", "password")
	assert.Equal(t, http.StatusOK, served.Code, served.Body.String())

	// LFS answers on the old path as on the present one
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	store, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	defer test.MockVariableValue(&storage.LFS, store)() // the test settings start without LFS
	batch := func(repoPath, user, password string) *httptest.ResponseRecorder {
		return x25Do(h, http.MethodPost, repoPath+".git/info/lfs/objects/batch", user, password, func(r *http.Request) {
			r.Header.Set("Accept", "application/vnd.git-lfs+json")
			r.Header.Set("Content-Type", "application/vnd.git-lfs+json")
			r.Body = io.NopCloser(strings.NewReader(`{"operation":"download","objects":[{"oid":"` + strings.Repeat("a", 64) + `","size":1}]}`))
		})
	}
	assert.Equal(t, http.StatusUnauthorized, batch(old, "", "").Code)
	lfsServed := batch(old, "user2", "password")
	assert.Equal(t, http.StatusOK, lfsServed.Code, lfsServed.Body.String())
	assert.Equal(t, batch("/org3/repo3", "user2", "password").Code, lfsServed.Code)

	signIn := func(name string) func(*http.Request) {
		form := url.Values{"user_name": {name}, "password": {"password"}}
		req := httptest.NewRequest(http.MethodPost, "/user/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		require.Equal(t, http.StatusSeeOther, resp.Code, "sign-in of %s: %s", name, resp.Body.String())
		cookies := map[string]*http.Cookie{} // the sign-in renews the session: the last cookie of a name counts
		for _, c := range resp.Result().Cookies() {
			cookies[c.Name] = c
		}
		return func(r *http.Request) {
			r.Header.Set("Accept", "text/html")
			for _, c := range cookies {
				r.AddCookie(c)
			}
		}
	}
	reader := x25Do(h, http.MethodGet, old, "", "", signIn("user2"))
	assert.Equal(t, http.StatusMovedPermanently, reader.Code)
	assert.Equal(t, "/org3/repo3", reader.Header().Get("Location"))

	stranger := signIn("user8")
	for _, path := range []string{old + "?go-get=1", "/org17/x25none/repo3?go-get=1"} {
		assert.Equal(t, http.StatusOK, x25Do(h, http.MethodGet, path, "", "", stranger).Code, path)
	}
	for _, path := range []string{"/org17/x25hidden", "/org17/x25hidden/repo/issues", "/org17/x25none", "/org17/x25none/repo/issues"} {
		resp := x25Do(h, http.MethodGet, path, "", "", stranger)
		assert.Equal(t, http.StatusNotFound, resp.Code, path)
		assert.Contains(t, resp.Body.String(), "notification_count", path)
	}
}
