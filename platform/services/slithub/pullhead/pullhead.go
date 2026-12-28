// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pullhead hides the head repository of a change request from a caller who cannot read it
// (BR-REPO-02-053, SEC-W18m, X18b). It never imports services/convert.
package pullhead

import (
	"context"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/gitdiff"
)

// Hidden reports whether doer (nil: an anonymous reader) must not be shown the head repository of pr: the head is
// another repository that is pending deletion, or whose code the doer cannot read. An error hides the head.
func Hidden(ctx context.Context, pr *issues_model.PullRequest, doer *user_model.User) bool {
	if pr.HeadRepo == nil || pr.HeadRepoID == pr.BaseRepoID {
		return false
	}
	pending, err := slithub_repodeletion_model.IsPending(ctx, pr.HeadRepoID)
	if err != nil {
		log.Error("pullhead.IsPending[%d]: %v", pr.HeadRepoID, err)
		return true
	}
	if pending {
		return true
	}
	p, err := access_model.GetDoerRepoPermission(ctx, pr.HeadRepo, doer)
	if err != nil {
		log.Error("pullhead.GetDoerRepoPermission[%d]: %v", pr.HeadRepoID, err)
		return true
	}
	return !p.CanRead(unit.TypeCode)
}

// FillFromBase fills the head of a hidden change request from the base repository alone: the branch name from the
// branch row, the commit from the base repository's pull ref, the diff stat computed on the base repository.
// Head.RepoID stays -1 and Head.Repository nil. It never opens the head repository.
func FillFromBase(ctx context.Context, gitRepo *git.Repository, pr *issues_model.PullRequest, apiPR *api.PullRequest) {
	if exist, err := git_model.IsBranchExist(ctx, pr.HeadRepoID, pr.HeadBranch); err != nil {
		log.Error("pullhead.IsBranchExist[%d]: %v", pr.HeadRepoID, err)
	} else if exist {
		apiPR.Head.Ref = pr.HeadBranch
	}
	sha, err := gitRepo.GetRefCommitID(ctx, pr.GetGitHeadRefName())
	if err != nil {
		if !git.IsErrNotExist(err) {
			log.Error("pullhead.GetRefCommitID[%s]: %v", pr.GetGitHeadRefName(), err)
		}
		return
	}
	apiPR.Head.Sha = sha
	stat, err := gitdiff.GetDiffShortStat(ctx, gitRepo, &gitdiff.DiffCommonOptions{BeforeCommitID: pr.MergeBase, AfterCommitID: sha})
	if err != nil {
		log.Error("pullhead.GetDiffShortStat: %v", err)
		return
	}
	apiPR.ChangedFiles, apiPR.Additions, apiPR.Deletions = &stat.NumFiles, &stat.TotalAddition, &stat.TotalDeletion
}
