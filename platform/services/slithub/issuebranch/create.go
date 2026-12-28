// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuebranch

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
	repo_service "gitea.dev/services/repository"
	files_service "gitea.dev/services/repository/files"
	slithub_prtemplate "gitea.dev/services/slithub/prtemplate"
	slithub_refname "gitea.dev/services/slithub/refname"
)

// ErrInvalidBranchName is returned for an empty, too long or malformed branch name.
var ErrInvalidBranchName = util.NewInvalidArgumentErrorf("the branch name is not valid")

const (
	// maxSlugLength bounds the title part of the default branch name (A-50, no operator sets it).
	maxSlugLength = 50
	// maxBranchNameLength is the bound of the platform's own new branch form.
	maxBranchNameLength = 100
)

// seams for the failure tests
var (
	newPullRequest = pull_service.NewPullRequest
	createBranch   = repo_service.CreateNewBranchFromCommit
	pushSeed       = (*files_service.TemporaryUploadRepository).Push
)

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// BranchName is the default branch name of an issue: "<index>-<slug>", or "issue-<index>" for an empty slug.
func BranchName(index int64, title string) string {
	slug := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(title), "-"), "-")
	if len(slug) > maxSlugLength {
		slug = strings.TrimRight(slug[:maxSlugLength], "-")
	}
	if slug == "" {
		return fmt.Sprintf("issue-%d", index)
	}
	return fmt.Sprintf("%d-%s", index, slug)
}

// changeTitle is the issue title without any draft prefix: a change request from an issue is ready (LR-4).
func changeTitle(issue *issues_model.Issue) string {
	title := strings.TrimSpace(issue.Title)
	for {
		rest, ok := issues_model.CutWorkInProgressPrefix(title)
		// an empty configured prefix matches for ever without cutting
		if !ok || len(rest) == len(title) {
			break
		}
		title = strings.TrimSpace(rest)
	}
	if title == "" {
		return fmt.Sprintf("Issue #%d", issue.Index)
	}
	return title
}

// Create pushes branchName from the head of the default branch through the repository hooks and opens a change
// request from it that references issue, closing it on merge when closeIssue is set (D2).
func Create(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, issue *issues_model.Issue, branchName string, closeIssue bool) (*issues_model.PullRequest, error) {
	if issue.IsPull || issue.RepoID != repo.ID || !CanStart(ctx, doer, repo) {
		return nil, util.ErrNotExist
	}
	// these need no push, so a refused name leaves an empty repository empty (LR-14)
	if len(branchName) > maxBranchNameLength || branchName == "" || !git.IsValidRefPattern(branchName) {
		return nil, ErrInvalidBranchName
	}
	if err := slithub_refname.CheckBranch(branchName); err != nil {
		return nil, err
	}

	// its reader must outlive the request, or the clean-up below cannot read the branch tip
	gitRepo, err := git.OpenRepository(context.WithoutCancel(ctx), repo)
	if err != nil {
		return nil, err
	}
	defer gitRepo.Close()

	var start string
	if repo.IsEmpty {
		repo.DefaultBranch = util.IfZero(repo.DefaultBranch, setting.Repository.DefaultBranch)
		if start, err = seedDefaultBranch(ctx, doer, repo, gitRepo); err != nil {
			return nil, err
		}
		if repo, err = repo_model.GetRepositoryByID(ctx, repo.ID); err != nil {
			return nil, err
		}
	} else if start, err = gitRepo.GetBranchCommitID(ctx, repo.DefaultBranch); err != nil {
		return nil, err
	}

	// the body is built before the branch is pushed, so a template read error creates nothing
	body, err := description(ctx, doer, gitRepo, repo, issue, start, branchName, closeIssue)
	if err != nil {
		return nil, err
	}

	if err := createBranch(ctx, doer, repo, gitRepo, start, branchName); err != nil {
		return nil, err
	}

	pullIssue := &issues_model.Issue{
		RepoID: repo.ID, Repo: repo, Title: changeTitle(issue), PosterID: doer.ID, Poster: doer, IsPull: true, Content: body,
	}
	pr := &issues_model.PullRequest{
		HeadRepoID: repo.ID, BaseRepoID: repo.ID, HeadRepo: repo, BaseRepo: repo,
		HeadBranch: branchName, BaseBranch: repo.DefaultBranch, MergeBase: start,
		Type: issues_model.PullRequestGitea, Flow: issues_model.PullRequestFlowGithub,
	}
	err = newPullRequest(ctx, &pull_service.NewPullRequestOptions{Repo: repo, Issue: pullIssue, PullRequest: pr})
	if err == nil {
		return pr, nil
	}

	// the clean-up also runs when the client has gone
	ctx = context.WithoutCancel(ctx)
	// creation can fail after its transaction committed: then the change request and its branch stay
	if pr.ID > 0 {
		_, lookupErr := issues_model.GetPullRequestByID(ctx, pr.ID)
		if lookupErr == nil {
			log.Warn("issue branch: change request %d was created with an error: %v", pr.ID, err)
			return pr, nil
		}
		if !issues_model.IsErrPullRequestNotExist(lookupErr) {
			return nil, err
		}
	}
	// delete only the branch as this call left it
	if tip, tipErr := gitRepo.GetBranchCommitID(ctx, branchName); tipErr != nil || tip != start {
		log.Warn("issue branch: branch %q of repository %d is kept: tip %q, error %v", branchName, repo.ID, tip, tipErr)
	} else if delErr := repo_service.DeleteBranch(ctx, doer, repo, gitRepo, branchName); delErr != nil {
		log.Warn("issue branch: branch %q of repository %d is kept: %v", branchName, repo.ID, delErr)
	}
	return nil, err
}

// seedDefaultBranch pushes one empty commit to the default branch of an empty repository (LR-5).
func seedDefaultBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, gitRepo *git.Repository) (string, error) {
	t, err := files_service.NewTemporaryUploadRepository(repo)
	if err != nil {
		return "", err
	}
	defer t.Close()
	if err := t.Init(ctx, repo.ObjectFormatName); err != nil {
		return "", err
	}
	tree, err := t.WriteTree(ctx)
	if err != nil {
		return "", err
	}
	commit, err := t.CommitTree(ctx, &files_service.CommitTreeUserOptions{TreeHash: tree, CommitMessage: "Initial commit", DoerUser: doer})
	if err != nil {
		return "", err
	}
	if err := pushSeed(t, ctx, doer, commit, repo.DefaultBranch, false); err != nil {
		if !git.IsErrPushOutOfDate(err) {
			return "", err
		}
		// another first push won: continue from its head
		head, headErr := gitRepo.GetBranchCommitID(ctx, repo.DefaultBranch)
		if headErr != nil {
			return "", err
		}
		commit = head
	}
	update := &repo_model.Repository{ID: repo.ID, IsEmpty: false, DefaultBranch: repo.DefaultBranch}
	if err := repo_model.UpdateRepositoryColsWithAutoTime(ctx, update, "is_empty", "default_branch"); err != nil {
		return "", err
	}
	return commit, nil
}

// description is the applied change request template, if any, and the reference line (LR-3, LR-17).
func description(ctx context.Context, doer *user_model.User, gitRepo *git.Repository, repo *repo_model.Repository, issue *issues_model.Issue, start, branchName string, closeIssue bool) (string, error) {
	reference := fmt.Sprintf("Related to #%d", issue.Index)
	if closeIssue {
		reference = fmt.Sprintf("Closes #%d", issue.Index)
	}
	commit, err := gitRepo.GetCommit(ctx, start)
	if err != nil {
		return "", err
	}
	template, err := slithub_prtemplate.AutoContent(ctx, gitRepo, commit)
	if err != nil || strings.TrimSpace(template) == "" {
		return reference, err
	}
	vars, err := slithub_prtemplate.Vars(ctx, doer, branchName, repo.DefaultBranch, nil, changeTitle(issue))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(slithub_prtemplate.Substitute(template, vars), "\r\n") + "\n\n" + reference, nil
}
