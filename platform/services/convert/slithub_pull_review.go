// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert // slithub: BR-COLLAB-02-001

import (
	"context"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/modules/log"
)

// slithubRowRead marks a comment of a review list as read: findCodeComments loaded the rows in one query, so a
// comment left without one has none and slithubRange must not ask again.
func slithubRowRead(comment *issues_model.Comment) {
	if comment.Slithub == nil {
		comment.Slithub = new(reviewcomment.ReviewComment)
	}
}

// slithubRange is the line range of a code comment (D1): its own stored start, else its thread root's, else its own
// line. A read error is logged and gives the own line, so the REST read never fails because of it.
func slithubRange(ctx context.Context, comment *issues_model.Comment) (start, end int) {
	end = int(comment.UnsignedLine())
	if end == 0 {
		return 0, 0
	}
	row := comment.Slithub
	if row == nil {
		rows, err := reviewcomment.ByComments(ctx, []int64{comment.ID})
		if err != nil {
			log.Error("slithubRange: %v", err)
			return end, end
		}
		row = rows[comment.ID]
	}
	switch {
	case row == nil:
	case row.LineStart > 0:
		return int(row.LineStart), end
	case row.RootID > 0:
		// shortcut: one root lookup per reply on an anchored thread; batch in ToPullReviewCommentList if lists grow
		rows, err := reviewcomment.ByComments(ctx, []int64{row.RootID})
		if err != nil {
			log.Error("slithubRange: %v", err)
		} else if root := rows[row.RootID]; root != nil && root.LineStart > 0 {
			return int(root.LineStart), end
		}
	}
	return end, end
}
