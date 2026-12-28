// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package history holds the commit-keyed reads of the history API (BR-REPO-02-053).
package history // slithub: BR-REPO-02-053

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"

	"xorm.io/builder"
)

// CodeCommentsOnCommit returns the submitted change-request code comments of one repository whose recorded commit is
// sha (a full commit ID), oldest first. Comments of a pending review are left out; comments without a review are kept.
func CodeCommentsOnCommit(ctx context.Context, repoID int64, sha string) ([]*issues_model.Comment, error) {
	comments := make([]*issues_model.Comment, 0, 10)
	err := db.GetEngine(ctx).Select("comment.*").
		Join("INNER", "issue", "issue.id = comment.issue_id").
		Join("LEFT", "review", "review.id = comment.review_id").
		Where(builder.Eq{"comment.type": issues_model.CommentTypeCode, "comment.commit_sha": sha, "issue.repo_id": repoID, "issue.is_pull": true}).
		And(builder.Or(builder.Eq{"comment.review_id": 0}, builder.Neq{"review.type": issues_model.ReviewTypePending})).
		OrderBy("comment.created_unix ASC, comment.id ASC").
		Find(&comments)
	return comments, err
}
