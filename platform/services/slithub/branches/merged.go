// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branches

import (
	"context"
	"errors"
	"sort"
	"strings"

	git_model "gitea.dev/models/git"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
)

type mergedBranch struct{ name, id string }

// mergedNames reads "%(objectname) %(refname)" lines of git for-each-ref and returns the branches (refs under exactly
// refs/heads/) other than the default branch, sorted by name, each with its listed tip ID. A ref outside refs/heads/
// (a tag called like a branch, say) is ignored.
func mergedNames(output, defaultBranch string) []mergedBranch {
	var res []mergedBranch
	for line := range strings.SplitSeq(output, "\n") {
		id, ref, ok := strings.Cut(line, " ")
		name, isBranch := strings.CutPrefix(ref, git.BranchPrefix)
		if !ok || !isBranch || name == "" || name == defaultBranch {
			continue
		}
		res = append(res, mergedBranch{name: name, id: id})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].name < res[j].name })
	return res
}

// DeleteMerged deletes the branches whose tip the default branch tip contains, and returns the names deleted, sorted.
// Protected branches (exact or wildcard rule), the default branch and the change-request default target are skipped:
// every deletion goes through repo_service.DeleteBranch, which applies those checks and keeps the restorable record.
// Before each deletion the tip is read again; a branch that vanished or moved since the listing is skipped.
// shortcut: the delete is not conditional on the tip. Upgrade: conditional ref delete with the expected ID.
func DeleteMerged(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, gitRepo *git.Repository) ([]string, error) {
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return nil, err
	}
	if !perm.CanWrite(unit.TypeCode) {
		return nil, util.NewPermissionDeniedErrorf("permission denied to write code of repo %d", repo.ID)
	}
	defaultTip, err := gitRepo.GetBranchCommitID(ctx, repo.DefaultBranch)
	if err != nil {
		if errors.Is(err, util.ErrNotExist) || git.IsErrBranchNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	out, _, err := gitcmd.NewCommand("for-each-ref", "--format=%(objectname) %(refname)").
		AddOptionFormat("--merged=%s", defaultTip).AddDynamicArguments(git.BranchPrefix).WithRepo(gitRepo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	deleted := []string{}
	for _, b := range mergedNames(out, repo.DefaultBranch) {
		tip, err := gitRepo.GetBranchCommitID(ctx, b.name)
		if err != nil {
			if errors.Is(err, util.ErrNotExist) || git.IsErrBranchNotExist(err) {
				continue
			}
			return deleted, err
		}
		if tip != b.id {
			continue
		}
		switch err := repo_service.DeleteBranch(ctx, doer, repo, gitRepo, b.name); {
		case err == nil:
			deleted = append(deleted, b.name)
		case errors.Is(err, repo_service.ErrBranchIsDefault), errors.Is(err, git_model.ErrBranchIsProtected):
		case git.IsErrBranchNotExist(err):
		default:
			return deleted, err
		}
	}
	return deleted, nil
}
