// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullaction

import (
	"context"
	"strings"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
)

// RevertLink is the revert form of a merged request, or "" when the user may not revert or one revert of the
// merged commit would not undo the whole request (BR-CR-05-030).
func RevertLink(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest) string {
	if doer == nil || !pr.HasMerged || pr.MergedCommitID == "" || !perm.CanWrite(unit.TypeCode) {
		return ""
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		log.Error("revert action: load base repository of %-v: %v", pr, err)
		return ""
	}
	if !pr.BaseRepo.CanContentChange() {
		return ""
	}
	if exist, err := git_model.IsBranchExist(ctx, pr.BaseRepoID, pr.BaseBranch); err != nil || !exist {
		if err != nil {
			log.Error("revert action: target branch of %-v: %v", pr, err)
		}
		return ""
	}
	whole, err := WholeChange(ctx, pr)
	if err != nil {
		log.Error("revert action: compare %-v: %v", pr, err)
		return ""
	}
	if !whole {
		return ""
	}
	return pr.BaseRepo.Link() + "/_cherrypick/" + pr.MergedCommitID + "/" + util.PathEscapeSegments(pr.BaseBranch) + "?cherry-pick-type=revert"
}

// WholeChange is true when the merged commit, taken against its first parent, holds the whole change of the request.
func WholeChange(ctx context.Context, pr *issues_model.PullRequest) (bool, error) {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return false, err
	}
	run := func(cmd *gitcmd.Command) (string, error) {
		out, _, err := cmd.WithRepo(pr.BaseRepo).RunStdString(ctx)
		return out, err
	}
	out, err := run(gitcmd.NewCommand("rev-list", "--parents", "-n", "1").AddDynamicArguments(pr.MergedCommitID))
	if err != nil {
		return false, err
	}
	ids := strings.Fields(out) // the commit, then its parents
	if len(ids) < 2 {
		return false, nil
	}
	head, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
	if err != nil {
		return false, err
	}
	// the merge commit of this request's head
	if len(ids) == 3 && ids[2] == head {
		return true, nil
	}
	if pr.MergeBase == "" {
		return false, nil
	}
	// every entry holds status, path, both modes and both full object IDs
	diff := func(from, to string) (string, error) {
		return run(gitcmd.NewCommand("diff", "--raw", "-z", "--no-renames", "--no-abbrev").AddDynamicArguments(from, to))
	}
	merged, err := diff(ids[1], pr.MergedCommitID)
	if err != nil {
		return false, err
	}
	request, err := diff(pr.MergeBase, head)
	if err != nil {
		return false, err
	}
	return merged != "" && merged == request, nil
}

// RevertNeedsNewBranch is true for a protected branch: a revert reaches it through a change request only.
func RevertNeedsNewBranch(ctx context.Context, repoID int64, branch string) (bool, error) {
	return branchrule_model.GuardedBranch(ctx, repoID, branch) // slithub: BR-REPO-05-001 writers push directly under the default rule
}
