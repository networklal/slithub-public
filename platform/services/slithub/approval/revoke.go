// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
)

// ErrNoApproval answers a revoke by a user who holds no approval (RA-10).
var ErrNoApproval = util.ErrorWrapTranslatable(util.NewInvalidArgumentErrorf("no approval to revoke"), "slithub.approval.no_approval")

// RevokeMessage is stored with the dismissal entry of the timeline; stored content is not localised.
const RevokeMessage = "Approval revoked by the reviewer."

// checkRevokable returns the doer's approvals on a change request that still takes reviews: ErrNoApproval when
// there is none, the base closed error (unwrapped) when the change request is closed or merged.
func checkRevokable(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) (issues_model.ReviewList, error) {
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	own, err := ownApprovals(ctx, doer, issue)
	if err != nil {
		return nil, err
	}
	if len(own) == 0 {
		return nil, ErrNoApproval
	}
	if issue.IsClosed || issue.PullRequest.HasMerged {
		return nil, pull_service.ErrDismissRequestOnClosedPR{}
	}
	return own, nil
}

// Revoke dismisses every approval of the doer on the change request: the older ones silently, the newest with a
// timeline entry and a notification. It acts only on the doer's own reviews.
func Revoke(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) error {
	own, err := checkRevokable(ctx, doer, issue)
	if err != nil {
		return err
	}
	return dismissOwn(ctx, doer, issue, own)
}

func dismissOwn(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, own issues_model.ReviewList) error {
	newest := own[0]
	for _, r := range own {
		if r.ID > newest.ID {
			newest = r
		}
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		for _, r := range own {
			if r.ID != newest.ID {
				if err := issues_model.DismissReview(ctx, r, true); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	// outside the transaction: the service notifies
	_, err := pull_service.DismissReview(ctx, newest.ID, issue.RepoID, RevokeMessage, doer, true, false)
	return err
}

// RevokeWithReview submits the box's text and pending code comments as a Comment review, then revokes. The
// checks of Revoke run first, so a refused revoke leaves no review behind.
func RevokeWithReview(ctx context.Context, doer *user_model.User, gitRepo *git.Repository, issue *issues_model.Issue, content, commitID string, attachments []string) error {
	own, err := checkRevokable(ctx, doer, issue)
	if err != nil {
		return err
	}
	pending, err := issues_model.GetCurrentReview(ctx, doer, issue)
	if err != nil && !issues_model.IsErrReviewNotExist(err) {
		return err
	}
	if strings.TrimSpace(content) != "" || pending != nil {
		if _, _, err := pull_service.SubmitReview(ctx, doer, gitRepo, issue, issues_model.ReviewTypeComment, content, commitID, attachments); err != nil && !issues_model.IsContentEmptyErr(err) {
			return err
		}
	}
	return dismissOwn(ctx, doer, issue, own)
}
