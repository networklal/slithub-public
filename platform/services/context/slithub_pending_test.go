// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context // slithub: BR-REPO-01-027

import (
	"net/http"
	"net/http/httptest"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/pendingrepo"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pendingTestContext builds the web context of a request to /{username}/{reponame} as the router gives it to
// repoAssignment: the path parameters hold the (internal) owner name, the owner is loaded, the doer may be nil.
func pendingTestContext(t *testing.T, method, target, username, reponame string, owner, doer *user_model.User) (*Context, *httptest.ResponseRecorder) {
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, nil)
	base := NewBaseContextForTest(t, resp, req)
	chiCtx := chi.NewRouteContext()
	chiCtx.URLParams.Add("username", username)
	chiCtx.URLParams.Add("reponame", reponame)
	base.SetContextValue(chi.RouteCtxKey, chiCtx)
	ctx := NewWebContext(base, nil, nil)
	ctx.Repo.Owner, ctx.Doer, ctx.IsSigned = owner, doer, doer != nil
	return ctx, resp
}

// TestPendingGoGetAnswersAsAbsent (H11): HEAD is not answered by the go-get middleware, so the pending lookup must not
// run for go-get=1: the pending name answers as an absent one, and the same request without go-get still finds it.
func TestPendingGoGetAnswersAsAbsent(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	prepare := func(method, target, repo string) (*Context, *httptest.ResponseRecorder, *repoAssignmentPrepareDataStruct) {
		ctx, resp := pendingTestContext(t, method, target, "user2", repo, owner, nil)
		data := &repoAssignmentPrepareDataStruct{ownerName: "user2", repoName: repo}
		repoAssignmentPrepareRepo(ctx, data)
		return ctx, resp, data
	}

	ctx, pendingResp, data := prepare(http.MethodHead, "/user2/repo1?go-get=1", "repo1")
	assert.Nil(t, ctx.Data["SlithubPendingDeletion"])
	assert.Nil(t, data.repo)
	_, absentResp, _ := prepare(http.MethodHead, "/user2/no-such-repo?go-get=1", "no-such-repo")
	assert.Equal(t, absentResp.Code, pendingResp.Code)
	assert.Equal(t, http.StatusOK, pendingResp.Code)

	// control: without go-get the pending repository is found for HEAD on its home
	ctx, _, data = prepare(http.MethodHead, "/user2/repo1", "repo1")
	assert.Equal(t, true, ctx.Data["SlithubPendingDeletion"])
	require.NotNil(t, data.repo)
	assert.Equal(t, int64(1), data.repo.ID)
}

// TestPendingSubgroupPath (H10, L1): a repository of a subgroup is reached under the group path, while the route
// parameters carry the internal owner name; the allow-list and the settings test compare the rewritten path.
func TestPendingSubgroupPath(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 99, Segment: "sub", Depth: 1}}, map[int64]string{99: "rootg"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	internal := grouptree.InternalName(3)

	assert.Equal(t, "/"+internal+"/repo3/settings", pendingrepo.RequestPath(httptest.NewRequest(http.MethodGet, "/rootg/sub/repo3/settings", nil)))
	assert.Equal(t, "/user2/repo1", pendingrepo.RequestPath(httptest.NewRequest(http.MethodGet, "/user2/repo1", nil)))

	assign := func(method, target string, doer *user_model.User) (*Context, *httptest.ResponseRecorder) {
		ctx, resp := pendingTestContext(t, method, target, internal, "repo3", org3, doer)
		data := &repoAssignmentPrepareDataStruct{ownerName: internal, repoName: "repo3"}
		repoAssignmentPrepareRepo(ctx, data)
		if data.repo == nil || ctx.Written() {
			return ctx, resp
		}
		repoAssignmentLegacy(ctx, data)
		return ctx, resp
	}
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	// the owner gets through on the settings page and on the home
	for _, target := range []string{"/rootg/sub/repo3/settings", "/rootg/sub/repo3"} {
		ctx, resp := assign(http.MethodGet, target, user2)
		assert.Equal(t, true, ctx.Data["SlithubPendingDeletion"], target)
		assert.False(t, ctx.Written(), "%s: %s", target, resp.Body.String())
		require.NotNil(t, ctx.Repo.Repository, target)
		assert.Equal(t, "repo3", ctx.Repo.Repository.Name, target)
	}
	// a non-manager gets the 404 of any hidden repository
	_, resp := assign(http.MethodGet, "/rootg/sub/repo3/settings", nil)
	assert.Equal(t, http.StatusNotFound, resp.Code)
	// the owner's POST to the settings page needs action=delete (the page's own forms), anything else is a 404
	ctx, resp := assign(http.MethodPost, "/rootg/sub/repo3/settings", user2)
	assert.Equal(t, http.StatusNotFound, resp.Code)
	assert.True(t, ctx.Written())
	ctx, resp = assign(http.MethodPost, "/rootg/sub/repo3/settings?action=delete", user2)
	assert.False(t, ctx.Written(), resp.Body.String())
}

// TestPendingSettingsGateExactPath (L1): a repository named settings has the home /{owner}/settings; a POST to it is
// not a POST to the settings page, and a POST to /{owner}/settings/settings is.
func TestPendingSettingsGateExactPath(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})

	gate := func(method, target, reponame string) bool {
		ctx, _ := pendingTestContext(t, method, target, "user2", reponame, owner, owner)
		ctx.Data["SlithubPendingDeletion"] = true
		repo1.Name = reponame
		repoAssignmentLegacy(ctx, &repoAssignmentPrepareDataStruct{ownerName: "user2", repoName: reponame, repo: repo1})
		return ctx.Written()
	}
	assert.False(t, gate(http.MethodPost, "/user2/settings", "settings"), "the home of a repository named settings is not its settings page")
	assert.True(t, gate(http.MethodPost, "/user2/settings/settings", "settings"), "the settings page of a repository named settings")
	assert.True(t, gate(http.MethodPost, "/user2/repo1/settings", "repo1"))
}
