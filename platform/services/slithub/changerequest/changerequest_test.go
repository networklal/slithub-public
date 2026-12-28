// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package changerequest

import (
	"errors"
	"strings"
	"testing"

	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"
	pull_service "gitea.dev/services/pull"
	slithub_repo_service "gitea.dev/services/slithub/repository"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func permOf(types ...unit.Type) *access_model.Permission {
	var units []*repo_model.RepoUnit
	for _, u := range types {
		units = append(units, &repo_model.RepoUnit{Type: u})
	}
	p := &access_model.Permission{}
	p.SetUnitsWithDefaultAccessMode(units, perm_model.AccessModeRead)
	return p
}

func TestGate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	all := permOf(unit.TypeCode, unit.TypePullRequests)
	with := func(change func(*repo_model.Repository)) *repo_model.Repository {
		r := *repo
		change(&r)
		return &r
	}
	for name, c := range map[string]struct {
		perm *access_model.Permission
		repo *repo_model.Repository
	}{
		"pull requests not readable": {permOf(unit.TypeCode), repo},
		"code not readable":          {permOf(unit.TypePullRequests), repo},
		"empty":                      {all, with(func(r *repo_model.Repository) { r.IsEmpty = true })},
		"archived":                   {all, with(func(r *repo_model.Repository) { r.IsArchived = true })},
		"mirror":                     {all, with(func(r *repo_model.Repository) { r.IsMirror = true })},
	} {
		for _, write := range []bool{false, true} {
			assert.ErrorIs(t, Gate(ctx, doer, c.perm, c.repo, write), util.ErrNotExist, "%s write=%v", name, write)
		}
	}
	require.NoError(t, Gate(ctx, doer, all, repo, false))
	require.NoError(t, Gate(ctx, doer, all, repo, true))

	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 4, true))
	auditor := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	require.NoError(t, Gate(ctx, auditor, all, private, false))
	err := Gate(ctx, auditor, all, private, true)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Equal(t, auditorText, err.Error())

	creating := with(func(r *repo_model.Repository) { r.Status = repo_model.RepositoryBeingMigrated }) // BR-MIG-01-007
	require.NoError(t, Gate(ctx, doer, all, creating, false))
	err = Gate(ctx, doer, all, creating, true)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Equal(t, "Repository is being created, you could retry after it finished", err.Error())
}

type rateRefusal struct{}

func (rateRefusal) Error() string             { return "slow down" }
func (rateRefusal) RetryAfterSeconds() string { return "1" }
func (rateRefusal) RefusalStatus() int        { return 429 }

func TestErrorCodes(t *testing.T) {
	for _, c := range []struct {
		err           error
		code, message string
	}{
		{pull_service.ErrIsClosed, CodeNotFound, notFoundText},
		{util.NewNotExistErrorf("ref %q does not exist", "x"), CodeNotFound, `ref "x" does not exist`},
		{pull_service.ErrNoPermissionToMerge, CodeForbidden, noMergeText},
		{user_model.ErrBlockedUser, CodeForbidden, user_model.ErrBlockedUser.Error()},
		{issues_model.ErrMustCollaborator, CodeForbidden, issues_model.ErrMustCollaborator.Error()},
		{forbidden(noUpdateText), CodeForbidden, noUpdateText},
		{pull_service.ErrHasMerged, CodeUnprocessable, "The PR is already merged"},
		{pull_service.ErrIsWorkInProgress, CodeUnprocessable, "Work in progress PRs cannot be merged"},
		{pull_service.ErrNotMergeableState, CodeUnprocessable, tryAgainText},
		{pull_service.ErrIsChecking, CodeUnprocessable, tryAgainText},
		{util.ErrorWrap(pull_service.ErrNotReadyToMerge, "Does not have enough approvals"), CodeUnprocessable, "Does not have enough approvals"},
		{pull_service.ErrHeadCommitsNotAllVerified, CodeUnprocessable, pull_service.ErrHeadCommitsNotAllVerified.Error()},
		{&asymkey_service.ErrWontSign{Reason: "nokey"}, CodeUnprocessable, "wont sign: nokey"},
		{pull_service.ErrDependenciesLeft, CodeUnprocessable, pull_service.ErrDependenciesLeft.Error()},
		{pull_service.ErrInvalidMergeStyle{Style: "squash"}, CodeUnprocessable, "squash is not allowed an allowed merge style for this repository"},
		{pull_service.ErrMergeConflicts{StdErr: "secret"}, CodeUnprocessable, "merge failed because of conflict"},
		{pull_service.ErrRebaseConflicts{StdErr: "secret"}, CodeUnprocessable, "rebase failed because of conflict"},
		{pull_service.ErrMergeUnrelatedHistories{StdErr: "secret"}, CodeUnprocessable, "merge failed because of unrelated histories"},
		{&git.ErrPushOutOfDate{}, CodeUnprocessable, "merge push out of date"},
		{pull_service.ErrSHADoesNotMatch{}, CodeUnprocessable, headMismatchText},
		{&git.ErrPushRejected{}, CodeUnprocessable, "PushRejected without remote error message"},
		{&git.ErrPushRejected{Message: "no"}, CodeUnprocessable, "PushRejected with remote message: no"},
		{issues_model.ErrDependenciesLeft{}, CodeUnprocessable, depsLeftText},
		{issues_model.ErrIssueAlreadyChanged, CodeUnprocessable, issues_model.ErrIssueAlreadyChanged.Error()},
		{issues_model.ErrPullRequestAlreadyExists{}, CodeUnprocessable, issues_model.ErrPullRequestAlreadyExists{}.Error()},
		{unprocessable(upToDateText), CodeUnprocessable, upToDateText},
		{rateRefusal{}, CodeRateLimited, "slow down"},
		{errors.New("fatal: /srv/git/x"), CodeInternal, "internal error"},
	} {
		code, message := Code(c.err)
		assert.Equal(t, c.code, code, "%T %v", c.err, c.err)
		assert.Equal(t, c.message, message, "%T", c.err)
	}
}

// openRequest is fixture pull request 2 (branch2 into master of repo 1, ahead and not behind) with its issue, and the poster.
func openRequest(t *testing.T) (*issues_model.PullRequest, *repo_model.Repository, *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	require.NoError(t, pr.LoadIssue(t.Context()))
	pr.Issue.Repo = pr.BaseRepo
	return pr, pr.BaseRepo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pr.Issue.PosterID})
}

func TestTitleRules(t *testing.T) {
	pr, repo, doer := openRequest(t)
	registry.Replace(nil)
	limit := int(registry.Int(registry.KeyIssuesTitleMaxLength, registry.Scope{Kind: registry.ScopeInstance}))
	for _, title := range []string{"", "   ", strings.Repeat("a", limit+1)} {
		assert.ErrorIs(t, slithub_repo_service.CheckTitle(title), util.ErrUnprocessableContent, "%q", title)
		// missing branches: without the title rule Create answers "not found"
		_, err := Create(t.Context(), doer, repo, "no-base", "no-head", title, "")
		assert.ErrorIs(t, err, util.ErrUnprocessableContent, "create %q", title)
		err = Update(t.Context(), doer, permOf(unit.TypePullRequests), pr, &title, nil, nil)
		assert.ErrorIs(t, err, util.ErrUnprocessableContent, "update %q", title)
	}
	assert.NoError(t, slithub_repo_service.CheckTitle(strings.Repeat("a", limit)))
}

func TestUpdateBranchUpToDate(t *testing.T) {
	pr, repo, _ := openRequest(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	err := UpdateBranch(t.Context(), owner, false, pr, false)
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Equal(t, upToDateText, err.Error())
}

func TestUpdateCloseWithOpenDependency(t *testing.T) {
	pr, repo, doer := openRequest(t)
	issues, err := repo.GetUnit(t.Context(), unit.TypeIssues)
	require.NoError(t, err)
	issues.IssuesConfig().EnableDependencies = true
	blocker := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	require.False(t, blocker.IsClosed)
	require.NoError(t, issues_model.CreateIssueDependency(t.Context(), doer, pr.Issue, blocker))
	closed := "CLOSED"
	err = Update(t.Context(), doer, permOf(unit.TypePullRequests), pr, nil, nil, &closed)
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Equal(t, depsLeftText, err.Error())
}

// TestUpdateBranchPublicOnly: a public-only token does not reach a private head project behind a public base.
func TestUpdateBranchPublicOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	request := func() *issues_model.PullRequest {
		return &issues_model.PullRequest{
			Issue:    &issues_model.Issue{},
			BaseRepo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}),
			HeadRepo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2}),
			Flow:     issues_model.PullRequestFlowAGit,
		}
	}
	assert.Equal(t, errNotFound, UpdateBranch(t.Context(), doer, true, request(), false))
	err := UpdateBranch(t.Context(), doer, false, request(), false)
	require.ErrorIs(t, err, util.ErrPermissionDenied, "the head check passes; an AGit request ends at the permission")
	assert.Equal(t, noUpdateText, err.Error())
}
