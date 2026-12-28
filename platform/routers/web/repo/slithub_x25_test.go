// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-01-029

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/web/middleware"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type x25Call struct {
	owner, doer int64
	repo        string
	service     string // default git-upload-pack
	post        bool   // POST of the service instead of info/refs
	scope       auth_model.AccessTokenScope
	credential  string
	fromOutside bool
}

// x25Git runs one Git request the way the route does after GitOwner.
func x25Git(t *testing.T, c x25Call) (int, string) {
	if c.service == "" {
		c.service = "git-upload-pack"
	}
	method, target, handler := http.MethodGet, "/o/"+c.repo+".git/info/refs?service="+c.service, GetInfoRefs
	if c.post {
		method, target = http.MethodPost, "/o/"+c.repo+".git/"+c.service
		handler = ServiceUploadPack
		if c.service == "git-receive-pack" {
			handler = ServiceReceivePack
		}
	}
	req := httptest.NewRequest(method, target, strings.NewReader("0000"))
	req.Header.Set("Content-Type", "application/x-"+c.service+"-request")
	addr := "192.0.2.7"
	if c.fromOutside {
		addr = "198.51.100.7"
	}
	req = req.WithContext(slithub_ipallow.WithAddr(reqctx.NewRequestContextForTest(t), addr))
	resp := httptest.NewRecorder()
	base := gitea_context.NewBaseContext(resp, req)
	base.Locale = &translation.MockLocale{}
	ctx := gitea_context.NewWebContext(base, &contexttest.MockRender{}, nil)
	ctx.SetContextValue(chi.RouteCtxKey, chi.NewRouteContext())
	ctx.SetPathParam("reponame", c.repo+".git")
	ctx.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.owner})
	if c.doer != 0 {
		contexttest.LoadUser(t, ctx, c.doer)
		ctx.IsSigned = true
	}
	if c.scope != "" {
		ctx.Data["ApiTokenScope"] = c.scope
	}
	if c.credential != "" {
		ctx.Data[middleware.ContextDataKeyAuthCredential] = c.credential
	}
	handler(ctx)
	return resp.Code, resp.Body.String()
}

func x25Redirect(t *testing.T, ownerID int64, name string, repoID int64) {
	require.NoError(t, db.Insert(t.Context(), &repo_model.Redirect{OwnerID: ownerID, LowerName: name, RedirectRepoID: repoID}))
}

func x25Set(t *testing.T, id int64, col string, bean *repo_model.Repository) {
	_, err := db.GetEngine(t.Context()).ID(id).Cols(col).Update(bean)
	require.NoError(t, err)
}

// TestX25GitOldRepositoryServed: contract X25 item 2: an old repository name is served in place to a reader, and
// answers every other caller like a missing name.
func TestX25GitOldRepositoryServed(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	x25Redirect(t, 5, "x25transfer", 1) // repository 1 came from user5
	x25Redirect(t, 5, "x25moved", 3)    // repository 3 of organisation 3 (visible) came from user5
	for _, c := range []x25Call{
		{owner: 2, repo: "oldrepo1"},
		{owner: 2, repo: "oldrepo1", service: "git-receive-pack"},
		{owner: 2, repo: "oldrepo1.wiki"},
		{owner: 5, repo: "x25transfer"},
	} {
		c.doer = 2
		code, body := x25Git(t, c)
		assert.Equal(t, http.StatusOK, code, "%s %s: %s", c.repo, c.service, body)
	}
	x25Set(t, 1, "is_private", &repo_model.Repository{IsPrivate: true})
	for _, service := range []string{"git-upload-pack", "git-receive-pack"} {
		for owner, name := range map[int64]string{2: "oldrepo1", 5: "x25transfer"} {
			wantCode, want := x25Git(t, x25Call{owner: owner, doer: 8, repo: "x25none", service: service})
			assert.Equal(t, http.StatusNotFound, wantCode, want)
			code, body := x25Git(t, x25Call{owner: owner, doer: 8, repo: name, service: service})
			assert.Equal(t, wantCode, code, "%s %s", name, service)
			assert.Equal(t, want, body, "%s %s", name, service)
		}
	}

	// a member with a public-only token: not on the old address, refused on the present one
	const publicOnly = auth_model.AccessTokenScope("public-only,write:repository")
	code, _ := x25Git(t, x25Call{owner: 5, doer: 2, repo: "x25moved", scope: publicOnly})
	assert.Equal(t, http.StatusNotFound, code, "old address")
	code, _ = x25Git(t, x25Call{owner: 3, doer: 2, repo: "repo3", scope: publicOnly})
	assert.Equal(t, http.StatusForbidden, code, "present address")

	// organisation 3 holds an address list and blocks personal tokens
	listRange(t, 3, "192.0.2.0/24")
	t.Cleanup(func() { clearRanges(t); registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyTokenPolicyPersonal, Value: registry.TokenPolicyBlocked}})
	credential := func(uid int64) string {
		tok := &auth_model.AccessToken{UID: uid, Name: "x25-moved", Scope: auth_model.AccessTokenScopeAll}
		require.NoError(t, auth_model.NewAccessToken(context.Background(), tok))
		return "access-token:" + strconv.FormatInt(tok.ID, 10)
	}
	stranger, reader := credential(8), credential(2)
	wantCode, want := x25Git(t, x25Call{owner: 5, doer: 8, repo: "x25none", credential: stranger, fromOutside: true})
	code, body := x25Git(t, x25Call{owner: 5, doer: 8, repo: "x25moved", credential: stranger, fromOutside: true})
	assert.Equal(t, wantCode, code)
	assert.Equal(t, want, body)
	assert.NotContains(t, body, "org3")
	code, body = x25Git(t, x25Call{owner: 5, doer: 2, repo: "x25moved", credential: reader, fromOutside: true})
	assert.NotEqual(t, http.StatusOK, code, "a reader keeps the refusal of the organisation")
	assert.Contains(t, body, "org3")

	// the target of an inactive owner: a reader gets that refusal, a stranger the answer of a missing name
	_, err := db.GetEngine(t.Context()).ID(2).Cols("is_active").Update(&user_model.User{IsActive: false})
	require.NoError(t, err)
	code, body = x25Git(t, x25Call{owner: 5, doer: 1, repo: "x25transfer"})
	assert.Equal(t, http.StatusForbidden, code, body)
	code, _ = x25Git(t, x25Call{owner: 5, doer: 8, repo: "x25transfer"})
	assert.Equal(t, http.StatusNotFound, code)
}

// TestX25GitHiddenLikeMissing: contract X25 item 2 (R3): on the present address a caller who may not know a
// repository gets the answer of a missing one, whatever its state or the scope of the token.
func TestX25GitHiddenLikeMissing(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	defer test.MockVariableValue(&setting.Repository.EnablePushCreateUser, false)()
	defer test.MockVariableValue(&setting.Repository.EnablePushCreateOrg, false)()
	defer test.MockVariableValue(&git.DefaultFeatures().SupportProcReceive, true)()
	x25Set(t, 16, "is_archived", &repo_model.Repository{IsArchived: true}) // private, of user2

	for _, scope := range []auth_model.AccessTokenScope{"", "public-only,write:repository", "read:user"} {
		for _, service := range []string{"git-upload-pack", "git-receive-pack"} {
			for owner, repos := range map[int64][]string{2: {"repo2", "repo16"}, 3: {"repo5"}} {
				wantCode, want := x25Git(t, x25Call{owner: owner, doer: 8, repo: "x25none", service: service, scope: scope})
				assert.Equal(t, http.StatusNotFound, wantCode, "%s %s: %s", scope, service, want)
				for _, repo := range repos {
					code, body := x25Git(t, x25Call{owner: owner, doer: 8, repo: repo, service: service, scope: scope})
					assert.Equal(t, wantCode, code, "%s %s %s", repo, scope, service)
					assert.Equal(t, want, body, "%s %s %s", repo, scope, service)
				}
			}
		}
	}

	code, _ := x25Git(t, x25Call{owner: 2, doer: 2, repo: "repo16", service: "git-receive-pack"})
	assert.Equal(t, http.StatusForbidden, code, "archived, owner")
	code, _ = x25Git(t, x25Call{owner: 2, doer: 2, repo: "repo2", scope: "read:user"})
	assert.Equal(t, http.StatusForbidden, code, "missing scope, owner")
	// the level of the token comes from the service, not from the lowered access mode of a proc-receive push
	for _, post := range []bool{false, true} {
		call := x25Call{owner: 2, doer: 2, repo: "repo1", service: "git-receive-pack", post: post, scope: "read:repository"}
		code, _ = x25Git(t, call)
		assert.Equal(t, http.StatusForbidden, code, "read scope, post=%v", post)
		call.scope = "write:repository"
		code, body := x25Git(t, call)
		assert.Equal(t, http.StatusOK, code, "write scope, post=%v: %s", post, body)
	}
	// push to create: the scope of the token is asked before the repository is made
	defer test.MockVariableValue(&setting.Repository.EnablePushCreateUser, true)()
	call := x25Call{owner: 2, doer: 2, repo: "x25none", service: "git-receive-pack", scope: "read:repository"}
	code, _ = x25Git(t, call)
	assert.Equal(t, http.StatusForbidden, code, "push to create, read scope")
	call.scope = "write:repository"
	code, body := x25Git(t, call)
	assert.Equal(t, http.StatusOK, code, "push to create, write scope: %s", body)
}
