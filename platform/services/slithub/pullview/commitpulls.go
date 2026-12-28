// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullview

import (
	"context"
	"slices"
	"strings"
	"time"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
)

// maxCommitPullChecks bounds the ancestry checks of one commit page view. No BRD row or operator sets it (A-50).
// A commit reached by more than this many change request heads may miss links beyond the lowest-numbered ones.
const maxCommitPullChecks = 20

// CommitPulls returns the change requests of the repository that contain the commit: the head ref reaches it and
// the recorded merge base does not. It returns nil for a wiki page and for a doer who may not read change requests,
// and then runs no git command. It logs errors and returns what it has.
func CommitPulls(ctx context.Context, perm access_model.Permission, repo *repo_model.Repository, sha string, isWiki bool) []*issues_model.PullRequest {
	if isWiki || !MayReadPulls(perm) {
		return nil
	}
	loaded := map[int64]*issues_model.PullRequest{}
	mergeBaseOf := func(index int64) (string, bool) {
		pr, err := issues_model.GetPullRequestByIndex(ctx, repo.ID, index)
		if err != nil {
			if !issues_model.IsErrPullRequestNotExist(err) {
				log.Error("GetPullRequestByIndex: %v", err)
			}
			return "", false
		}
		loaded[index] = pr
		if pr.MergeBase != "" {
			return pr.MergeBase, true
		}
		// an AGit request before its first mergeability check has no recorded merge base yet
		mb, err := git.MergeBase(ctx, repo, "refs/heads/"+pr.BaseBranch, pr.GetGitHeadRefName())
		if err != nil {
			log.Error("MergeBase: %v", err)
			return "", false
		}
		return mb, true
	}
	var pulls []*issues_model.PullRequest
	for _, index := range containing(ctx, repo, sha, mergeBaseOf) {
		pulls = append(pulls, loaded[index])
	}
	return pulls
}

// commitPullsTimeout bounds the git queries of one commit page (SEC-05, A-50: the value of suggestTimeout in the
// reviewer package); a variable so a test can spend it.
var commitPullsTimeout = 3 * time.Second

// containing returns, in ascending order, the indexes of the change requests whose head ref reaches sha and whose
// merge base (mergeBaseOf) does not. Only refs/pull/<index>/head count; at most maxCommitPullChecks are checked.
func containing(ctx context.Context, repo git.RepositoryFacade, sha string, mergeBaseOf func(index int64) (string, bool)) []int64 {
	ctx, cancel := context.WithTimeout(ctx, commitPullsTimeout)
	defer cancel()
	out, _, err := gitcmd.NewCommand("for-each-ref", "--format=%(refname)").
		AddOptionFormat("--contains=%s", sha).AddArguments("refs/pull/*/head").WithRepo(repo).RunStdString(ctx)
	if err != nil {
		log.Error("for-each-ref --contains: %v", err)
		return nil
	}
	var candidates []int64
	for _, line := range strings.Fields(out) {
		if index, ok := git.RefName(line).PullIndex(); ok {
			candidates = append(candidates, index)
		}
	}
	slices.Sort(candidates)
	candidates = candidates[:min(len(candidates), maxCommitPullChecks)]

	var kept []int64
	for _, index := range candidates {
		mb, ok := mergeBaseOf(index)
		if !ok {
			continue
		}
		err := gitcmd.NewCommand("merge-base", "--is-ancestor").AddDynamicArguments(sha, mb).WithRepo(repo).RunWithStderr(ctx)
		switch {
		case err == nil: // the base already holds the commit
		case gitcmd.IsErrorExitCode(err, 1):
			kept = append(kept, index)
		default:
			log.Error("merge-base --is-ancestor: %v", err)
		}
	}
	return kept
}
