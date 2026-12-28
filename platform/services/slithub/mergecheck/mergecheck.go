// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mergecheck is the pipeline-before-merge check of a top-level group (contract W18-CR09 D4, BR-CR-09-001).
package mergecheck

import (
	"context"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/checkstate"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// Codes of a refusal (RD-22).
const (
	CodeNone       = "none"
	CodeIncomplete = "incomplete"
	CodeFailed     = "failed"
	CodeSkipped    = "skipped"
	CodeUnreadable = "unreadable"
)

var reasons = map[string]string{
	CodeNone:       "no pipeline has run on the head commit",
	CodeIncomplete: "the pipeline has not completed",
	CodeFailed:     "the pipeline failed",
	CodeSkipped:    "a skipped pipeline does not count as passing",
	CodeUnreadable: "the pipeline state could not be read",
}

// Message is the API text of a refusal code (R6 names the rule).
func Message(code string) string { return "merge: rule group_pipeline: " + reasons[code] }

// LocaleKey is the merge box text of a refusal code.
func LocaleKey(code string) string { return "slithub.merge_check.blocked_" + code }

// Root is the top-level group above ownerID, or ownerID itself.
func Root(ownerID int64) int64 {
	if a := grouptree.Ancestors(ownerID); len(a) > 0 {
		return a[len(a)-1]
	}
	return ownerID
}

func rootScope(root int64) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: root, OrgID: root}
}

// PolicyOf reads the two values of the top-level group root; rows below it never count (RD-9).
func PolicyOf(root int64) (required, skippedPasses bool) {
	s := rootScope(root)
	return registry.Bool(registry.KeyMergePipelineRequired, s), registry.Bool(registry.KeyMergeSkippedPipelinePasses, s)
}

// Policy is the policy that binds repo; nothing for a project of a user (RD-2).
func Policy(ctx context.Context, repo *repo_model.Repository) (required, skippedPasses bool, root *user_model.User, err error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return false, false, nil, err
	}
	if !repo.Owner.IsOrganization() {
		return false, false, nil, nil
	}
	root = repo.Owner
	if id := Root(repo.OwnerID); id != repo.OwnerID {
		if root, err = user_model.GetUserByID(ctx, id); err != nil {
			return false, false, nil, err
		}
	}
	required, skippedPasses = PolicyOf(root.ID)
	return required, skippedPasses, root, nil
}

// evaluate judges the latest state of each check of the head commit (RD-5, RD-6, RD-22).
func evaluate(states []string, skippedPasses bool) string {
	if len(states) == 0 {
		return CodeNone
	}
	unfinished, allSkipped := false, true
	for _, s := range states {
		if checkstate.Failing(s) {
			return CodeFailed
		}
		unfinished = unfinished || !checkstate.Completed(s)
		allSkipped = allSkipped && s == "skipped"
	}
	switch {
	case unfinished:
		return CodeIncomplete
	case allSkipped && !skippedPasses:
		return CodeSkipped
	}
	return ""
}

// Refusal is the code of the group check for pr, "" when it does not refuse. It fails closed (RD-8) and judges the
// head commit of the request, never a queue commit (RD-23).
func Refusal(ctx context.Context, pr *issues_model.PullRequest) string {
	code, err := refusal(ctx, pr)
	if err != nil {
		log.Error("slithub merge check of %-v: %v", pr, err)
		return CodeUnreadable
	}
	return code
}

func refusal(ctx context.Context, pr *issues_model.PullRequest) (string, error) {
	if err := pr.LoadIssue(ctx); err != nil {
		return "", err
	}
	if pr.HasMerged || pr.Issue.IsClosed {
		return "", nil
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return "", err
	}
	required, skippedPasses, _, err := Policy(ctx, pr.BaseRepo)
	if err != nil || !required {
		return "", err
	}
	sha, err := headCommit(ctx, pr)
	if err != nil {
		return "", err
	}
	statuses, err := git_model.GetLatestCommitStatus(ctx, pr.BaseRepoID, sha, db.ListOptionsAll)
	if err != nil {
		return "", err
	}
	states := make([]string, len(statuses))
	for i, s := range statuses {
		states[i] = string(s.State)
	}
	return evaluate(states, skippedPasses), nil
}

// headCommit is the head commit as pull_service.GetPullRequestCommitStatusState reads it.
func headCommit(ctx context.Context, pr *issues_model.PullRequest) (string, error) {
	if err := pr.LoadHeadRepo(ctx); err != nil {
		return "", err
	}
	if pr.HeadRepo == nil { // a deleted head project is no error of LoadHeadRepo
		return "", repo_model.ErrRepoNotExist{ID: pr.HeadRepoID}
	}
	repo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.HeadRepo)
	if err != nil {
		return "", err
	}
	defer closer.Close()
	if pr.Flow == issues_model.PullRequestFlowAGit {
		return repo.GetRefCommitID(ctx, pr.GetGitHeadRefName())
	}
	return repo.GetBranchCommitID(ctx, pr.HeadBranch)
}
