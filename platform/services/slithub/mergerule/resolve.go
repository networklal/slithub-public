// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access" // slithub: BR-COLLAB-02-001
	"gitea.dev/models/slithub/grouprole"        // slithub: BR-GOV-02-008
	mergerule_model "gitea.dev/models/slithub/mergerule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/automergequeue"
)

// CanResolve reports whether doer may resolve or reopen a thread of issue (RB-16): the poster, users with write
// access to change requests, and the eligible approvers of an applicable approval rule.
func CanResolve(ctx context.Context, issue *issues_model.Issue, doer *user_model.User) (bool, error) {
	ok, err := issues_model.CanMarkConversation(ctx, issue, doer)
	if err != nil || ok || doer == nil || !issue.IsPull {
		return ok, err
	}
	if err := issue.LoadRepo(ctx); err != nil {
		return false, err
	}
	if issue.Repo.IsArchived {
		return false, nil
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		return false, err
	}
	pr := issue.PullRequest
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return false, err
	}
	pb, err := git_model.GetFirstMatchProtectedBranchRule(ctx, issue.RepoID, pr.BaseBranch)
	if err != nil || pb == nil {
		return false, err
	}
	if sa, err := grouprole.Acting(ctx, issue.Repo.OwnerID, doer.ID); err != nil || sa != nil { // slithub: BR-GOV-02-008
		return false, err // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	return mergerule_model.IsEligibleApprover(ctx, pb, pr, doer.ID)
}

// MayResolveTimeline is who may resolve a timeline thread besides its author: writers of an issue; on a change // slithub: BR-COLLAB-02-001
// request whoever CanResolve allows, because these threads count for the merge block (A-414 item 4). // slithub: BR-COLLAB-02-001
func MayResolveTimeline(ctx context.Context, perm access_model.Permission, issue *issues_model.Issue, doer *user_model.User) (bool, error) { // slithub: BR-COLLAB-02-001
	if doer == nil { // slithub: BR-COLLAB-02-001
		return false, nil // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	if !issue.IsPull { // slithub: BR-COLLAB-02-001
		return perm.CanWriteIssuesOrPulls(false), nil // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	return CanResolve(ctx, issue, doer) // slithub: BR-COLLAB-02-001
} // slithub: BR-COLLAB-02-001

// AfterResolve rechecks a scheduled auto-merge at once: nothing else notifies it of a resolve. Errors are logged.
func AfterResolve(ctx context.Context, comment *issues_model.Comment) {
	if err := comment.LoadIssue(ctx); err != nil {
		log.Error("AfterResolve: %v", err)
		return
	}
	if !comment.Issue.IsPull {
		return
	}
	if err := comment.Issue.LoadPullRequest(ctx); err != nil {
		log.Error("AfterResolve: %v", err)
		return
	}
	startAutoMergeCheck(ctx, comment.Issue.PullRequest)
}

var startAutoMergeCheck = automergequeue.StartAutoMergeCheckByPullHead
