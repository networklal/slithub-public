// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-04-020

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	approval_model "gitea.dev/models/slithub/approval"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	slithub_automerge "gitea.dev/services/slithub/automerge"
)

func init() {
	issues_model.SlithubContentChanged = approvedContentChanged
}

// approvedContentChanged is the comparison behind the approval count; only an answer without error is cached.
func approvedContentChanged(ctx context.Context, pr *issues_model.PullRequest, approved, head string) bool {
	base, err := git.GetFullCommitID(ctx, pr.BaseRepo, git.BranchPrefix+pr.BaseBranch)
	if err != nil {
		log.Error("approvedContentChanged: base branch of %-v: %v", pr, err)
		return true
	}
	v, err := cache.GetString(fmt.Sprintf("pr_content:%d:%s:%s:%s", pr.BaseRepoID, base, approved, head), func() (string, error) {
		changed, _, err := checkIfPRContentChanged(ctx, pr, approved, head)
		if err != nil {
			return "", err
		}
		return strconv.FormatBool(changed), nil
	})
	if err != nil {
		log.Error("approvedContentChanged: %-v: %v", pr, err)
	}
	return v != "false"
}

// SyncHead brings refs/pull/N/head to the head branch where the two differ, so that the commit that is judged is the
// commit that is merged. It asks no right: it does what the push job does.
func SyncHead(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) (moved bool, err error) {
	if err := pr.LoadIssue(ctx); err != nil {
		return false, err
	}
	if pr.HasMerged || pr.Issue.IsClosed || pr.Flow == issues_model.PullRequestFlowAGit || pr.HeadBranch == "" {
		return false, nil
	}
	if err := pr.LoadHeadRepo(ctx); err != nil {
		return false, err
	}
	if pr.HeadRepo == nil {
		return false, nil
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return false, err
	}
	head, err := git.GetFullCommitID(ctx, pr.HeadRepo, git.BranchPrefix+pr.HeadBranch)
	if errors.Is(err, util.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	old, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
	if err != nil {
		log.Error("SyncHead: head ref of %-v: %v", pr, err)
		old = "" // counts as moved, the fetch below repairs it
	}
	if old == head {
		return false, nil
	}
	var doerID int64
	if doer != nil {
		doerID = doer.ID
	}
	if err := slithub_automerge.CancelIfHeadMoves(ctx, doerID, pr); err != nil {
		return false, err
	}
	if err := PushToBaseRepo(ctx, pr); err != nil {
		return false, err
	}
	changed := true
	if old != "" {
		changed, _ = PRContentChanged(ctx, pr, old, head)
	}
	if changed {
		if err := removeOutdatedApprovals(ctx, doer, pr); err != nil {
			log.Error("SyncHead: removeOutdatedApprovals: %v", err) // the gate does not need it
		}
	}
	StartPullRequestCheckImmediately(ctx, pr)
	return true, nil
}

// removeOutdatedApprovals marks the reviews stale and, unless the project keeps approvals, dismisses them.
func removeOutdatedApprovals(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) error {
	stale := issues_model.MarkReviewsAsStale(ctx, pr.IssueID)
	pb, err := slithubProtectionRule(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		log.Error("GetFirstMatchProtectedBranchRule: %v", err)
	}
	var dismiss error
	if err != nil || approval_model.DismissOnPush(ctx, pr.BaseRepo, pb) { // an unreadable rule dismisses
		dismiss = DismissApprovalReviews(ctx, doer, pr)
	}
	return errors.Join(stale, dismiss)
}

// MergeHead runs before the merge gate and returns the commit the merge is pinned to. A head ref behind its branch
// is moved and the merge refused. A closed change request and a doer who may not merge get "" and nothing is
// written: the gate gives its refusal.
func MergeHead(ctx context.Context, doer *user_model.User, perm *access_model.Permission, pr *issues_model.PullRequest) (string, error) {
	if err := pr.LoadIssue(ctx); err != nil {
		return "", err
	}
	if pr.HasMerged || pr.Issue.IsClosed {
		return "", nil
	}
	if allowed, err := IsUserAllowedToMerge(ctx, pr, *perm, doer); err != nil || !allowed {
		return "", err
	}
	if moved, err := SyncHead(ctx, doer, pr); err != nil {
		return "", err
	} else if moved {
		return "", ErrSHADoesNotMatch{}
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return "", err
	}
	return git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
}

// MergeJudged merges the commit MergeHead returned and no other; named is the head the caller sent, if any.
func MergeJudged(ctx context.Context, prID int64, doer *user_model.User, style repo_model.MergeStyle, head, named, message string) error {
	if head == "" || (named != "" && named != head) {
		return ErrSHADoesNotMatch{GivenSHA: named, CurrentSHA: head}
	}
	return Merge(ctx, prID, doer, style, head, message, false)
}

// PRContentChanged reports whether a push changed the diff of a change request, and the new merge base. A failed
// check counts as a change (fail closed).
func PRContentChanged(ctx context.Context, pr *issues_model.PullRequest, oldCommitID, newCommitID string) (changed bool, mergeBase string) {
	changed, mergeBase, err := checkIfPRContentChanged(ctx, pr, oldCommitID, newCommitID)
	if err != nil {
		log.Error("checkIfPRContentChanged: %v", err)
		return true, mergeBase
	}
	return changed, mergeBase
}
