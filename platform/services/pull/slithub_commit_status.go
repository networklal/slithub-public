// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-05-017

import (
	"context"
	"fmt"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/commitstatus"
	"gitea.dev/modules/log"
	slithub_checksource "gitea.dev/services/slithub/checksource"
)

// SlithubCommitStatusResult is the state of one commit as the merge gate of a target branch judges it.
type SlithubCommitStatusResult struct {
	State    commitstatus.CommitStatusState
	Statuses []*git_model.CommitStatus // after the source filter
	Required []string
}

// SlithubCommitStatusOf judges the statuses of sha for a merge into branch; the merge gate and the merge queue
// share it (contract W18-CR05a, amendment item 5).
func SlithubCommitStatusOf(ctx context.Context, repo *repo_model.Repository, branch, sha string) (*SlithubCommitStatusResult, error) {
	commitStatuses, err := git_model.GetLatestCommitStatus(ctx, repo.ID, sha, db.ListOptionsAll)
	if err != nil {
		return nil, fmt.Errorf("GetLatestCommitStatus: %w", err)
	}

	pb, err := git_model.GetFirstMatchProtectedBranchRule(ctx, repo.ID, branch)
	if err != nil {
		return nil, fmt.Errorf("LoadProtectedBranch: %w", err)
	}
	requiredContexts, err := EffectiveRequiredContexts(ctx, repo, pb)
	if err != nil {
		return nil, err
	}
	if commitStatuses, err = slithub_checksource.Filter(ctx, repo.ID, sha, pb, commitStatuses); err != nil { // slithub: BR-REPO-05-007
		log.Error("checksource.Filter: %v", err) // slithub: BR-REPO-05-007
	} // slithub: BR-REPO-05-007

	return &SlithubCommitStatusResult{
		State:    MergeRequiredContextsCommitStatus(commitStatuses, requiredContexts),
		Statuses: commitStatuses,
		Required: requiredContexts,
	}, nil
}
