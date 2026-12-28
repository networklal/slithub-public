// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/slithub/replywindow"

	"xorm.io/builder"
)

// CheckReplyWindow refuses a reply to the thread of root when its window has closed.
func CheckReplyWindow(root *issues_model.Comment) error {
	if replywindow.Closed(root.CreatedUnix) {
		return ErrReplyWindowClosed{}
	}
	return nil
}

// CheckCodeReply judges a request to add a code comment (D3a, A-414 items 2 and 3). It acts only when the request
// takes the upstream reply branch: the named review must be one the doer may reply to, and the thread must be open.
func CheckCodeReply(ctx context.Context, issueID, doerID int64, treePath string, line int64, pendingReview bool, replyReviewID int64) error {
	if pendingReview || replyReviewID == 0 {
		return nil
	}
	// the upstream function, so check and creation agree (for line 0 it matches any comment of the path)
	exists, err := issues_model.ReviewExists(ctx, &issues_model.Issue{ID: issueID}, treePath, line)
	if err != nil || !exists {
		return err
	}
	review, err := issues_model.GetReviewByID(ctx, replyReviewID)
	if issues_model.IsErrReviewNotExist(err) {
		return ErrReplyReviewNotExist{}
	} else if err != nil {
		return err
	}
	if review.IssueID != issueID || (review.Type == issues_model.ReviewTypePending && review.ReviewerID != doerID) {
		return ErrReplyReviewNotExist{}
	}

	onLine := builder.Eq{"comment.issue_id": issueID, "comment.type": issues_model.CommentTypeCode, "comment.tree_path": treePath}
	start := new(issues_model.Comment)
	has := false
	if review.Type != issues_model.ReviewTypePending {
		if has, err = db.GetEngine(ctx).Where(onLine).And("comment.line = ?", line).And("comment.review_id = ?", review.ID).
			OrderBy("comment.invalidated ASC, comment.id ASC").Get(start); err != nil {
			return err
		}
	}
	if !has {
		start = new(issues_model.Comment)
		if has, err = db.GetEngine(ctx).Join("INNER", "review", "review.id = comment.review_id").
			Where(onLine).And("comment.line = ?", line).And(builder.Neq{"review.type": issues_model.ReviewTypePending}).
			OrderBy("comment.invalidated ASC, comment.created_unix ASC, comment.id ASC").Get(start); err != nil {
			return err
		}
	}
	if !has {
		return nil
	}
	return CheckReplyWindow(start)
}

// CheckCap refuses a comment when the issue already holds the limit. Other users' pending code comments are not
// counted: they are invisible, so counting them would let any reader fill the limit unseen (D4).
// The count is read without a lock (RC-11: concurrent posts may pass it by the requests in flight).
func CheckCap(ctx context.Context, issueID, doerID int64) error {
	limit := registry.Int(registry.KeyCommentMaxPerObject, registry.Scope{Kind: registry.ScopeInstance})
	n, err := db.GetEngine(ctx).Table("comment").
		Join("LEFT", "review", "review.id = comment.review_id").
		Where(builder.Eq{"comment.issue_id": issueID}.And(builder.Or(
			builder.Eq{"comment.type": issues_model.CommentTypeComment},
			builder.Eq{"comment.type": issues_model.CommentTypeCode}.And(builder.Or(
				builder.Neq{"review.type": issues_model.ReviewTypePending},
				builder.Eq{"review.reviewer_id": doerID},
			).And(builder.NotNull{"review.id"})),
		))).Count()
	if err != nil {
		return err
	}
	if n >= limit {
		return ErrCommentLimit{Max: limit}
	}
	return nil
}
