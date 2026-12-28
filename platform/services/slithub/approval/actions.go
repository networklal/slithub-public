// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	approval_model "gitea.dev/models/slithub/approval"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	issue_service "gitea.dev/services/issue"
)

// Actions are the approval controls the merge box offers the doer (D10, RA-8, RA-9).
type Actions struct {
	Approve, ApproveAdditionally, Revoke bool
	HeadCommitID                         string
}

// ReviewBoxView is what the Files review box needs beyond the base.
type ReviewBoxView struct {
	AuthorMayApprove bool
	HasApproval      bool
}

// open reports whether the change request still takes reviews.
func open(ctx context.Context, issue *issues_model.Issue) (bool, error) {
	if err := issue.LoadPullRequest(ctx); err != nil {
		return false, err
	}
	if err := issue.LoadRepo(ctx); err != nil {
		return false, err
	}
	return !issue.IsClosed && !issue.PullRequest.HasMerged && !issue.Repo.IsArchived, nil
}

// ownApprovals lists the undismissed approvals of the doer on the change request, oldest first.
func ownApprovals(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) (issues_model.ReviewList, error) {
	return issues_model.FindReviews(ctx, issues_model.FindReviewOptions{
		ListOptions: db.ListOptionsAll,
		IssueID:     issue.ID,
		ReviewerID:  doer.ID,
		Types:       []issues_model.ReviewType{issues_model.ReviewTypeApprove},
		Dismissed:   optional.Some(false),
	})
}

// PageActions returns the controls for the doer, or nil when the page offers none: no doer, no head commit, a
// closed, merged or archived change request, a locked conversation the doer may not write to.
func PageActions(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, pb *git_model.ProtectedBranch, headCommitID string) (*Actions, error) {
	if doer == nil || headCommitID == "" || !issue.IsPull {
		return nil, nil
	}
	isOpen, err := open(ctx, issue)
	if err != nil || !isOpen {
		return nil, err
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, issue.Repo, doer)
	if err != nil {
		return nil, err
	}
	if issue_service.IsLockedForDoer(issue, perm) {
		return nil, nil
	}
	own, err := ownApprovals(ctx, doer, issue)
	if err != nil {
		return nil, err
	}
	a := &Actions{HeadCommitID: headCommitID, Revoke: len(own) > 0}
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	issue.PullRequest.Issue = issue
	counting, err := issues_model.CountingApprovals(ctx, pb, issue.PullRequest, own) // BR-CR-04-020
	if err != nil {
		return nil, err
	}
	current := slices.ContainsFunc(counting, func(r *issues_model.Review) bool { return !r.Stale })
	if current || (issue.IsPoster(doer.ID) && approval_model.PreventAuthor(ctx, issue.Repo)) {
		return a, nil
	}
	a.Approve = true
	a.ApproveAdditionally = pb != nil && pb.RequiredApprovals > 0 && issues_model.HasEnoughApprovals(ctx, pb, issue.PullRequest)
	return a, nil
}

// ReviewBox returns the review box values for the doer.
func ReviewBox(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) (*ReviewBoxView, error) {
	if err := issue.LoadRepo(ctx); err != nil {
		return nil, err
	}
	v := &ReviewBoxView{AuthorMayApprove: !approval_model.PreventAuthor(ctx, issue.Repo)}
	if doer == nil {
		return v, nil
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	if issue.IsClosed || issue.PullRequest.HasMerged {
		return v, nil
	}
	own, err := ownApprovals(ctx, doer, issue)
	if err != nil {
		return nil, err
	}
	v.HasApproval = len(own) > 0
	return v, nil
}
