// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package changerequest is the change request lifecycle of the GraphQL API, with the checks of the REST handlers
// (contract W18-CR09 D14, BR-CR-09-008). Only routers/api/graphql imports it.
package changerequest

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"
	issue_service "gitea.dev/services/issue"
	pull_service "gitea.dev/services/pull"
	slithub_repo_service "gitea.dev/services/slithub/repository"
	"gitea.dev/services/slithub/userclass/readonly"
)

// Error codes of Code; the values of extensions.code (F8 D4).
const (
	CodeForbidden     = "FORBIDDEN"
	CodeNotFound      = "NOT_FOUND"
	CodeUnprocessable = "UNPROCESSABLE"
	CodeRateLimited   = "RATE_LIMITED"
	CodeInternal      = "INTERNAL"
)

const (
	notFoundText      = "pull request not found"
	depsLeftText      = "cannot close this issue or pull request because it still has open dependencies"
	noMergeText       = "User not allowed to merge PR"
	noUpdateText      = "user is not allowed to update the head branch"
	upToDateText      = "pull request branch is up to date"
	notPosterText     = "user should be the poster or have write access to pull requests"
	mergedStateText   = "cannot change state of this pull request, it was already merged"
	sameHeadBaseText  = "Invalid PullRequest: There are no changes between the head and the base"
	auditorText       = "auditors have read-only access to this repository"
	tryAgainText      = "Please try again later"
	headMismatchText  = "head out of date"
	alreadyMergedText = "pull request is already merged"
	closedText        = "pull request is already closed"
)

func unprocessable(text string) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, "%s", text)
}

func forbidden(text string) error { return util.ErrorWrap(util.ErrPermissionDenied, "%s", text) }

var errNotFound = util.ErrorWrap(util.ErrNotExist, "%s", notFoundText)

// Gate is the REST route gates of the pulls group: util.ErrNotExist when the project holds no change requests or doer
// may not read them, and for a write util.ErrPermissionDenied for the read-only auditor class.
func Gate(ctx context.Context, doer *user_model.User, perm *access_model.Permission, repo *repo_model.Repository, write bool) error {
	if !repo.CanEnablePulls() || !perm.CanRead(unit.TypePullRequests) || !perm.CanRead(unit.TypeCode) {
		return util.ErrNotExist
	}
	if write && readonly.ReadOnlyByClass(ctx, repo, doer) {
		return forbidden(auditorText)
	}
	if write && repo.IsBeingCreated() {
		return forbidden("Repository is being created, you could retry after it finished")
	}
	return nil
}

// Create opens a change request from a branch of repo to another, as REST CreatePullRequest does.
func Create(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, base, head, title, body string) (*issues_model.PullRequest, error) {
	if err := slithub_repo_service.CheckTitle(title); err != nil {
		return nil, err
	}
	if head == base {
		return nil, unprocessable(sameHeadBaseText)
	}
	for _, name := range []string{base, head} {
		if ok, err := git_model.IsBranchExist(ctx, repo.ID, name); err != nil {
			return nil, err
		} else if !ok {
			return nil, util.NewNotExistErrorf("ref %q does not exist", name)
		}
	}
	existing, err := issues_model.GetUnmergedPullRequest(ctx, repo.ID, repo.ID, head, base, issues_model.PullRequestFlowGithub)
	if err == nil {
		return nil, issues_model.ErrPullRequestAlreadyExists{
			ID: existing.ID, IssueID: existing.Index, HeadRepoID: existing.HeadRepoID, BaseRepoID: existing.BaseRepoID,
			HeadBranch: existing.HeadBranch, BaseBranch: existing.BaseBranch,
		}
	} else if !issues_model.IsErrPullRequestNotExist(err) {
		return nil, err
	}
	pulls, err := repo.GetUnit(ctx, unit.TypePullRequests)
	if err != nil {
		return nil, err
	}
	issue := &issues_model.Issue{RepoID: repo.ID, Repo: repo, Title: title, PosterID: doer.ID, Poster: doer, IsPull: true, Content: body}
	pr := &issues_model.PullRequest{
		HeadRepoID: repo.ID, BaseRepoID: repo.ID, HeadBranch: head, BaseBranch: base, HeadRepo: repo, BaseRepo: repo,
		Type: issues_model.PullRequestGitea, AllowMaintainerEdit: pulls.PullRequestsConfig().DefaultAllowMaintainerEdit,
	}
	if err := pull_service.NewPullRequest(ctx, &pull_service.NewPullRequestOptions{Repo: repo, Issue: issue, PullRequest: pr}); err != nil {
		return nil, err
	}
	return pr, nil
}

// Update changes the title, the body and the state ("OPEN" or "CLOSED") of pr; nil leaves a field. pr.Issue is loaded
// and carries its repository. Every check runs before the first write.
func Update(ctx context.Context, doer *user_model.User, perm *access_model.Permission, pr *issues_model.PullRequest, title, body, state *string) error {
	issue := pr.Issue
	if !issue.IsPoster(doer.ID) && !perm.CanWrite(unit.TypePullRequests) {
		return forbidden(notPosterText)
	}
	if title != nil {
		if err := slithub_repo_service.CheckTitle(*title); err != nil {
			return err
		}
	}
	if state != nil && pr.HasMerged {
		return unprocessable(mergedStateText)
	}
	closing := state != nil && *state == "CLOSED" && !issue.IsClosed
	if closing && issue.Repo.IsDependenciesEnabled(ctx) {
		if none, err := issues_model.IssueNoDependenciesLeft(ctx, issue); err != nil {
			return err
		} else if !none {
			return unprocessable(depsLeftText)
		}
	}
	if title != nil {
		if err := issue_service.ChangeTitle(ctx, issue, doer, *title); err != nil {
			return err
		}
	}
	if body != nil {
		if err := issue_service.ChangeContent(ctx, issue, doer, *body, issue.ContentVersion); err != nil {
			return err
		}
	}
	if closing {
		return issue_service.CloseIssue(ctx, issue, doer, "")
	}
	if state != nil && *state == "OPEN" && issue.IsClosed {
		return issue_service.ReopenIssue(ctx, issue, doer, "")
	}
	return nil
}

// UpdateBranch brings the head branch of pr up to date with its base, as REST UpdatePullRequest does.
func UpdateBranch(ctx context.Context, doer *user_model.User, publicOnly bool, pr *issues_model.PullRequest, rebase bool) error {
	if pr.HasMerged {
		return unprocessable(alreadyMergedText)
	}
	if pr.Issue.IsClosed {
		return unprocessable(closedText)
	}
	if err := pr.LoadHeadRepo(ctx); err != nil {
		return err
	}
	if pr.HeadRepo == nil {
		return errNotFound
	}
	if _, err := slithub_repo_service.Readable(ctx, doer, publicOnly, pr.HeadRepo); errors.Is(err, util.ErrNotExist) {
		return errNotFound
	} else if err != nil {
		return err
	}
	allowed, err := pull_service.CheckUserAllowedToUpdate(ctx, pr, doer)
	if err != nil {
		return err
	}
	if (rebase && !allowed.RebaseAllowed) || (!rebase && !allowed.MergeAllowed) {
		return forbidden(noUpdateText)
	}
	diverging, err := git.GetDivergingCommits(ctx, pr.BaseRepo, pr.BaseBranch, pr.GetGitHeadRefName())
	if err != nil {
		return err
	}
	if diverging.Behind == 0 {
		return unprocessable(upToDateText)
	}
	return pull_service.Update(ctx, pr, doer, fmt.Sprintf("Merge branch '%s' into %s", pr.BaseBranch, pr.HeadBranch), rebase)
}

// Merge merges pr as REST MergePullRequest does; the head branch is never deleted. The caller has refused a change
// request that the merge queue holds (D13).
func Merge(ctx context.Context, doer *user_model.User, perm *access_model.Permission, pr *issues_model.PullRequest, style repo_model.MergeStyle, headline, body, expectedHead string) error {
	head, err := pull_service.MergeHead(ctx, doer, perm, pr) // BR-CR-04-020: the judged commit is the merged commit
	if err != nil {
		return err
	}
	if err := pull_service.CheckPullMergeable(ctx, doer, perm, pr, pull_service.MergeCheckTypeGeneral, style, false); err != nil {
		return err
	}
	message := strings.TrimSpace(headline)
	if message == "" {
		repo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
		if err != nil {
			return err
		}
		defer closer.Close()
		if message, _, err = pull_service.GetDefaultMergeMessage(ctx, repo, pr, style); err != nil {
			return err
		}
	}
	if body = strings.TrimSpace(body); body != "" {
		message += "\n\n" + body
	}
	return pull_service.MergeJudged(ctx, pr.ID, doer, style, head, expectedHead, message)
}

// List is the change requests of repo in the REST default order, with their issues.
func List(ctx context.Context, repo *repo_model.Repository, first, page int) (issues_model.PullRequestList, int64, error) {
	prs, total, err := issues_model.PullRequests(ctx, repo.ID, &issues_model.PullRequestsOptions{
		ListOptions: db.ListOptions{Page: page, PageSize: first}, State: "all",
	})
	if err != nil {
		return nil, 0, err
	}
	prs.SetBaseRepo(repo)
	issues, err := prs.LoadIssues(ctx)
	if err != nil {
		return nil, 0, err
	}
	for _, issue := range issues {
		issue.Repo = repo
	}
	return prs, total, nil
}

// Code maps an error of this package to its F8 code and the REST message. No Git output is put in an answer; an
// unknown error is logged and answered as "internal error" (A-414 item 15).
func Code(err error) (code, message string) {
	if refusal, ok := slithub_limit.AsRefusal(err); ok {
		return CodeRateLimited, refusal.Error()
	}
	var style pull_service.ErrInvalidMergeStyle
	var rejected *git.ErrPushRejected
	switch {
	case errors.Is(err, pull_service.ErrIsClosed):
		return CodeNotFound, notFoundText
	case errors.Is(err, pull_service.ErrNoPermissionToMerge):
		return CodeForbidden, noMergeText
	case errors.Is(err, pull_service.ErrHasMerged):
		return CodeUnprocessable, "The PR is already merged"
	case errors.Is(err, pull_service.ErrIsWorkInProgress):
		return CodeUnprocessable, "Work in progress PRs cannot be merged"
	case errors.Is(err, pull_service.ErrNotMergeableState), errors.Is(err, pull_service.ErrIsChecking):
		return CodeUnprocessable, tryAgainText
	case errors.Is(err, pull_service.ErrNotReadyToMerge), errors.Is(err, pull_service.ErrHeadCommitsNotAllVerified),
		errors.Is(err, pull_service.ErrDependenciesLeft), asymkey_service.IsErrWontSign(err):
		return CodeUnprocessable, err.Error()
	case errors.As(err, &style):
		return CodeUnprocessable, fmt.Sprintf("%s is not allowed an allowed merge style for this repository", style.Style)
	case pull_service.IsErrMergeConflicts(err):
		return CodeUnprocessable, "merge failed because of conflict"
	case pull_service.IsErrRebaseConflicts(err):
		return CodeUnprocessable, "rebase failed because of conflict"
	case pull_service.IsErrMergeUnrelatedHistories(err):
		return CodeUnprocessable, "merge failed because of unrelated histories"
	case git.IsErrPushOutOfDate(err):
		return CodeUnprocessable, "merge push out of date"
	case pull_service.IsErrSHADoesNotMatch(err):
		return CodeUnprocessable, headMismatchText
	case errors.As(err, &rejected):
		if rejected.Message == "" {
			return CodeUnprocessable, "PushRejected without remote error message"
		}
		return CodeUnprocessable, "PushRejected with remote message: " + rejected.Message
	case issues_model.IsErrDependenciesLeft(err):
		return CodeUnprocessable, depsLeftText
	case errors.Is(err, issues_model.ErrIssueAlreadyChanged), issues_model.IsErrPullRequestAlreadyExists(err),
		errors.Is(err, util.ErrUnprocessableContent):
		return CodeUnprocessable, err.Error()
	case errors.Is(err, util.ErrNotExist):
		return CodeNotFound, err.Error()
	case errors.Is(err, util.ErrPermissionDenied):
		return CodeForbidden, err.Error()
	}
	log.Error("graphql change request: %v", err)
	return CodeInternal, "internal error"
}
