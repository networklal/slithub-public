// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-GOV-02-008

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	environment_model "gitea.dev/models/slithub/environment"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/environment"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// collaborate makes uid a collaborator of the repository with mode until the test ends.
func collaborate(t *testing.T, repoID, uid int64, mode perm.AccessMode) {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(t.Context(), repo, u, mode))
}

func asMember(t *testing.T, r *web.Router, sa, method, path, body string) (int, string) {
	resp := sudoCall(t, r, sa, "user2", method, path, body, false)
	return resp.Code, resp.Body.String()
}

func TestDelegatedWritesNeedBoth(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	own := "token " + newToken(t, 5, auth_model.AccessTokenScopeAll)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	if has, err := db.GetEngine(ctx).Get(&repo_model.RepoUnit{RepoID: repo.ID, Type: unit.TypeActions}); err == nil && !has {
		require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{RepoID: repo.ID, Type: unit.TypeActions}))
	}
	_, err := environment.Put(ctx, owner, repo, "prod", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: &api.SlithubDeploymentBranchPolicy{CustomBranchPolicies: true}})
	require.NoError(t, err)
	branch, err := environment.AddBranch(ctx, owner, repo, "prod", "master", "branch")
	require.NoError(t, err)
	_, err = environment.SetSecret(ctx, owner, repo, "prod", "TOKEN", "v")
	require.NoError(t, err)
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	require.NoError(t, err)
	_, err = slithub_setting.Set(ctx, owner, scope, registry.KeyPushForbiddenFileNames, `.*\.exe`)
	require.NoError(t, err)
	t.Cleanup(func() { registry.Replace(nil) })
	pushRuleKept := func() bool {
		_, has, err := slithub_setting_model.Get(ctx, scope.Kind, scope.ID, registry.KeyPushForbiddenFileNames)
		require.NoError(t, err)
		return has
	}
	envs := "/repos/org3/repo3/environments/prod"
	calls := []struct{ method, path string }{
		{http.MethodGet, envs + "/secrets"},
		{http.MethodDelete, envs + "/deployment-branch-policies/" + strconv.FormatInt(branch.ID, 10)},
		{http.MethodDelete, envs + "/secrets/TOKEN"},
		{http.MethodDelete, envs},
	}

	collaborate(t, repo.ID, 5, perm.AccessModeRead)
	for _, c := range calls {
		code, body := asMember(t, r, sa, c.method, c.path, "")
		assert.Equal(t, http.StatusForbidden, code, c.method+" "+c.path)
		assert.Contains(t, body, "only repository administrators can change environments", c.path)
	}
	unittest.AssertExistsAndLoadBean(t, &environment_model.Environment{RepoID: repo.ID, LowerName: "prod"})
	code, _ := asMember(t, r, sa, http.MethodDelete, "/repos/org3/repo3/push_rules", "")
	assert.Equal(t, http.StatusForbidden, code)
	assert.True(t, pushRuleKept())
	for _, path := range []struct{ method, path, body string }{
		{http.MethodPut, envs, `{}`},
		{http.MethodPost, envs + "/deployment-branch-policies", `{"name":"x","type":"branch"}`},
	} {
		code, body := asMember(t, r, sa, path.method, path.path, path.body)
		assert.Equal(t, http.StatusForbidden, code, path.path)
		assert.Contains(t, body, "rule standing_access", path.path)
	}

	collaborate(t, repo.ID, 5, perm.AccessModeWrite)
	rename := "/repos/org3/repo3/branches/" + repo.DefaultBranch
	ownCode := sudoCall(t, r, own, "", http.MethodPatch, rename, `{"name":"x23b-renamed"}`, false).Code
	code, _ = asMember(t, r, sa, http.MethodPatch, rename, `{"name":"x23b-renamed"}`)
	assert.Equal(t, ownCode, code, "as for the service account's own token")
	assert.Equal(t, http.StatusForbidden, code)

	collaborate(t, repo.ID, 5, perm.AccessModeAdmin)
	for _, c := range calls {
		code, body := asMember(t, r, sa, c.method, c.path, "")
		assert.Less(t, code, 300, c.method+" "+c.path+" "+body)
	}
	code, body := asMember(t, r, sa, http.MethodDelete, "/repos/org3/repo3/push_rules", "")
	assert.Less(t, code, 300, body)
	assert.False(t, pushRuleKept())
	code, body = asMember(t, r, sa, http.MethodPatch, rename, `{"name":"x23b-renamed"}`)
	require.Less(t, code, 300, body)
	moved := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	t.Cleanup(func() {
		_, err := repo_service.RenameBranch(context.Background(), moved, owner, "x23b-renamed", repo.DefaultBranch)
		assert.NoError(t, err)
	})
	unittest.AssertExistsAndLoadBean(t, &git_model.Branch{RepoID: repo.ID, Name: "x23b-renamed"})
}

func TestDelegatedForksLeftOut(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	member := "token " + newToken(t, 2, auth_model.AccessTokenScopeAll)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE repository SET is_fork = ?, fork_id = ? WHERE id = ?", true, 3, 5)
	require.NoError(t, err)
	collaborate(t, 3, 5, perm.AccessModeRead)
	forks := func(auth, sudo string) string {
		resp := sudoCall(t, r, auth, sudo, http.MethodGet, "/repos/org3/repo3/forks", "", false)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		return resp.Body.String()
	}
	assert.NotContains(t, forks(sa, "user2"), `"repo5"`)
	assert.Contains(t, forks(member, ""), `"repo5"`)
	collaborate(t, 5, 5, perm.AccessModeRead)
	assert.Contains(t, forks(sa, "user2"), `"repo5"`)
	assert.Contains(t, forks(member, ""), `"repo5"`)
}

func TestDelegatedOwnerOnlyReadsAdded(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	paths := []string{"/orgs/org3/placeholders", "/orgs/org3/deploy_tokens", "/orgs/org3/ip_allowlist", "/orgs/org3/sso_revocations"}
	for _, p := range paths {
		code, body := asMember(t, r, sa, http.MethodGet, p, "")
		assert.Equal(t, http.StatusForbidden, code, p)
		assert.Contains(t, body, "rule intersection", p)
	}
	ownOrg3(t)
	for _, p := range paths {
		code, body := asMember(t, r, sa, http.MethodGet, p, "")
		assert.Equal(t, http.StatusOK, code, p+" "+body)
	}
}

func TestDelegatedReviewRefused(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user4")
	member := "token " + newToken(t, 4, auth_model.AccessTokenScopeAll)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	collaborate(t, repo.ID, 5, perm.AccessModeWrite)
	head, err := git.GetBranchCommitID(ctx, repo, "test_branch")
	require.NoError(t, err)
	require.NoError(t, git.UpdateRef(ctx, repo, "refs/pull/2/head", head))
	reviews := "/repos/org3/repo3/pulls/2/reviews"
	do := func(auth, method, path, body string) (int, string) {
		sudo := ""
		if auth == sa {
			sudo = "user4"
		}
		resp := sudoCall(t, r, auth, sudo, method, path, body, false)
		return resp.Code, resp.Body.String()
	}
	count := func() int64 {
		n, err := db.GetEngine(ctx).Count(new(issues_model.Review))
		require.NoError(t, err)
		return n
	}
	const refused = "delegation: a delegated request cannot approve or request changes"
	before := count()
	for _, body := range []string{`{"event":"APPROVED"}`, `{"event":"REQUEST_CHANGES","body":"no"}`} {
		code, text := do(sa, http.MethodPost, reviews, body)
		assert.Equal(t, http.StatusForbidden, code, body)
		assert.Contains(t, text, refused)
	}
	assert.Equal(t, before, count())

	code, text := do(sa, http.MethodPost, reviews, `{"event":"PENDING","body":"draft"}`)
	require.Equal(t, http.StatusOK, code, text)
	var pending api.PullReview
	require.NoError(t, json.Unmarshal([]byte(text), &pending))
	one := reviews + "/" + strconv.FormatInt(pending.ID, 10)
	for _, body := range []string{`{"event":"APPROVED"}`, `{"event":"REQUEST_CHANGES","body":"no"}`} {
		code, text = do(sa, http.MethodPost, one, body)
		assert.Equal(t, http.StatusForbidden, code, body)
		assert.Contains(t, text, refused)
	}
	code, text = do(sa, http.MethodPost, one, `{"event":"COMMENT","body":"seen"}`)
	assert.Equal(t, http.StatusOK, code, text)

	code, text = do(member, http.MethodPost, reviews, `{"event":"REQUEST_CHANGES","body":"no"}`)
	require.Equal(t, http.StatusOK, code, text)
	var rejected api.PullReview
	require.NoError(t, json.Unmarshal([]byte(text), &rejected))
	path := reviews + "/" + strconv.FormatInt(rejected.ID, 10)
	code, text = do(sa, http.MethodDelete, path, "")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, text, refused)
	unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: rejected.ID})
	code, text = do(member, http.MethodPost, reviews, `{"event":"APPROVED"}`)
	require.Equal(t, http.StatusOK, code, text)
	var approved api.PullReview
	require.NoError(t, json.Unmarshal([]byte(text), &approved))

	// the member's open request holds back his approval; a reading service account may not lift it
	collaborate(t, repo.ID, 5, perm.AccessModeRead)
	official := func() bool {
		return unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: approved.ID}).Official
	}
	request := &issues_model.Review{IssueID: unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: approved.ID}).IssueID, ReviewerID: 4, Type: issues_model.ReviewTypeRequest}
	requested := "/repos/org3/repo3/pulls/2/requested_reviewers"
	const user4 = `{"reviewers":["user4"]}`
	require.True(t, official())
	resp := call(t, r, newToken(t, 2, auth_model.AccessTokenScopeAll), http.MethodPost, requested, user4)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	require.False(t, official())
	code, text = do(sa, http.MethodDelete, requested, user4)
	assert.Equal(t, http.StatusUnprocessableEntity, code, text)
	unittest.AssertExistsAndLoadBean(t, request)
	assert.False(t, official())
	code, text = do(sa, http.MethodPost, reviews, `{"event":"COMMENT","body":"seen"}`)
	assert.Equal(t, http.StatusForbidden, code, text)
	assert.Contains(t, text, refused)
	unittest.AssertExistsAndLoadBean(t, request)
	assert.False(t, official())
	code, text = do(member, http.MethodDelete, requested, user4)
	assert.Equal(t, http.StatusNoContent, code, text)
	assert.True(t, official())
	code, text = do(sa, http.MethodPost, requested, user4)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "a re-request in the member's name: "+text)
	assert.True(t, official())
}

func TestDelegatedStatusRefused(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	collaborate(t, repo.ID, 5, perm.AccessModeWrite)
	sha, err := git.GetBranchCommitID(ctx, repo, "master")
	require.NoError(t, err)
	path, body := "/repos/org3/repo3/statuses/"+sha, `{"state":"success","context":"x23b"}`
	rows := func(creator int64) int64 {
		n, err := db.GetEngine(ctx).Where("repo_id = ? AND context = ? AND creator_id = ?", repo.ID, "x23b", creator).Count(new(git_model.CommitStatus))
		require.NoError(t, err)
		return n
	}
	code, text := asMember(t, r, sa, http.MethodPost, path, body)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, text, "delegation: a delegated request cannot report a commit status")
	assert.Zero(t, rows(2)+rows(5))
	for _, uid := range []int64{2, 5} {
		resp := call(t, r, newToken(t, uid, auth_model.AccessTokenScopeAll), http.MethodPost, path, body)
		assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
		assert.EqualValues(t, 1, rows(uid))
	}
}

func TestStandingAccessRoutes(t *testing.T) {
	prepareDelegation(t)
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	for method, paths := range map[string][]string{
		http.MethodPut: {
			"/roles/owner/users/user5", "/roles/owner/teams/1", "/roles/owner/groups/3", "/roles/owner/directory_groups",
			"/environments/prod", "/environments/prod/secrets/TOKEN",
		},
		http.MethodPost: {
			"/invitations", "/shares", "/former_collaborators/user5/reinstate", "/keys/tokens", "/deploy_tokens", "/transfer/accept",
			"/tag_protections", "/environments/prod/deployment-branch-policies", "/actions/runners",
			"/actions/runners/registration-token", "/actions/runners/1/token", "/approval_rules",
		},
		http.MethodPatch: {"/roles/1", "/tag_protections/1", "/hooks/git/pre-receive", "/approval_rules/1"},
	} {
		for _, p := range paths {
			code, body := asMember(t, r, sa, method, "/repos/user2/repo1"+p, `{}`)
			assert.Equal(t, http.StatusForbidden, code, method+" "+p)
			assert.Contains(t, body, "rule standing_access", method+" "+p)
		}
	}
	collaborate(t, 3, 5, perm.AccessModeAdmin)
	code, body := asMember(t, r, sa, http.MethodPut, "/repos/org3/repo3/roles/owner/users/user5", "")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "rule standing_access")
	unittest.AssertNotExistsBean(t, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 3, PrincipalID: 5})
	_, body = asMember(t, r, sa, http.MethodDelete, "/repos/org3/repo3/roles/owner/users/user5", "")
	assert.NotContains(t, body, "standing_access")
}
