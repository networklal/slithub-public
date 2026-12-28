// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pullview holds the read side of the change request views: the checks of the head commit, the merge
// status word of the page header and the permission rule for what a commit page may say about change requests
// (BR-CR-02-001, BR-CR-02-010).
package pullview

import (
	"context"
	"errors"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	asymkey_service "gitea.dev/services/asymkey"
	pull_service "gitea.dev/services/pull"
	slithub_mergecheck "gitea.dev/services/slithub/mergecheck" // slithub: BR-CR-09-001
)

// Merge status words of the page header.
const (
	StateReady    = "ready"
	StateBlocked  = "blocked"
	StateConflict = "conflict"
	StateChecking = "checking"
)

// Status is the merge status shown in the page header of an open change request.
type Status struct {
	State string
}

// MayReadPulls reports whether the permission reads the change request unit.
func MayReadPulls(perm access_model.Permission) bool {
	return perm.CanRead(unit.TypePullRequests)
}

// HeadStatuses returns the latest commit status per context of the head commit, as the merge box reads them.
// It logs and returns nil on error.
func HeadStatuses(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, headCommitID string) []*git_model.CommitStatus {
	statuses, err := git_model.GetLatestCommitStatus(ctx, repo.ID, headCommitID, db.ListOptionsAll)
	if err != nil {
		log.Error("GetLatestCommitStatus: %v", err)
		return nil
	}
	git_model.CommitStatusesApplyDoerPermission(ctx, doer, statuses)
	return statuses
}

// MergeStatus returns the merge status of an open, non-draft change request, or nil for a closed, merged or draft
// one and on error. It asks the merge gate's own check, so header and gate stay in step.
func MergeStatus(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) *Status {
	if err := pr.LoadIssue(ctx); err != nil {
		log.Error("LoadIssue: %v", err)
		return nil
	}
	if pr.HasMerged || pr.Issue.IsClosed || pr.IsWorkInProgress(ctx) {
		return nil
	}
	if pr.IsFilesConflicted() || pr.IsChecking() {
		return statusOf(pr, nil)
	}
	if !pr.IsStatusMergeable() && !pr.IsEmpty() { // ancestor and error: the gate refuses them
		return &Status{State: StateBlocked}
	}
	protectionErr := pull_service.CheckPullBranchProtections(ctx, pr, false)
	if protectionErr == nil { // the thread block is part of the merge gate, not of the protection check
		if _, block, err := mergerule_model.ThreadsBlock(ctx, pr); err != nil {
			log.Error("ThreadsBlock: %v", err)
			return nil
		} else if block {
			return &Status{State: StateBlocked}
		}
	}
	if protectionErr == nil && slithub_mergecheck.Refusal(ctx, pr) != "" { // slithub: BR-CR-09-001
		return &Status{State: StateBlocked} // slithub: BR-CR-09-001
	} // slithub: BR-CR-09-001
	if protectionErr == nil {
		if blocked, err := gateBlocks(ctx, doer, pr); err != nil {
			log.Error("MergeStatus: %-v: %v", pr, err)
			return nil
		} else if blocked {
			return &Status{State: StateBlocked}
		}
	}
	return statusOf(pr, protectionErr)
}

// gateBlocks asks the two requirements of the merge gate that the protection check does not: an open dependency and
// signed commits the platform cannot sign.
func gateBlocks(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) (bool, error) {
	if left, err := pull_service.DependenciesLeft(ctx, pr); err != nil || left {
		return left, err
	}
	pb, err := git_model.GetFirstMatchProtectedBranchRule(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil || pb == nil || !pb.RequireSignedCommits {
		return false, err
	}
	if doer == nil {
		return true, nil
	}
	repo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
	if err != nil {
		return false, err
	}
	defer closer.Close()
	_, _, _, err = asymkey_service.SignMerge(ctx, pr, doer, repo, pr.BaseBranch, pr.GetGitHeadRefName())
	if asymkey_service.IsErrWontSign(err) {
		return true, nil
	}
	return false, err
}

// statusOf maps the mergeability state and the result of the protection check to a status word.
func statusOf(pr *issues_model.PullRequest, protectionErr error) *Status {
	switch {
	case pr.IsFilesConflicted():
		return &Status{State: StateConflict}
	case pr.IsChecking():
		return &Status{State: StateChecking}
	case protectionErr == nil:
		return &Status{State: StateReady}
	case errors.Is(protectionErr, pull_service.ErrNotReadyToMerge):
		return &Status{State: StateBlocked}
	}
	log.Error("CheckPullBranchProtections: %v", protectionErr)
	return nil
}
