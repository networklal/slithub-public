// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"

	"gitea.dev/modules/git"
)

// openBranch opens a repository at a branch. A repository without Git data or without that branch gives a nil
// commit and no error; the caller closes the repository only when the commit is not nil.
func openBranch(ctx context.Context, facade git.RepositoryFacade, branch string, empty bool) (*git.Repository, *git.Commit, error) {
	if empty || branch == "" {
		return nil, nil, nil
	}
	if ok, err := git.IsRepositoryExist(ctx, facade); err != nil || !ok {
		return nil, nil, err
	}
	gitRepo, err := git.OpenRepository(ctx, facade)
	if err != nil {
		return nil, nil, err
	}
	commit, err := gitRepo.GetBranchCommit(ctx, branch)
	if err != nil {
		gitRepo.Close()
		if git.IsErrNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return gitRepo, commit, nil
}
