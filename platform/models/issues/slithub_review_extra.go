// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues // slithub: BR-CR-03-001

import (
	"context"

	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
)

// loadSlithubExtras fills Comment.Slithub for the code comments of the list with one query (W18-CR03a D7).
func (comments CommentList) loadSlithubExtras(ctx context.Context) error {
	ids := make([]int64, 0, len(comments))
	for _, c := range comments {
		if c.Type == CommentTypeCode {
			ids = append(ids, c.ID)
		}
	}
	rows, err := slithub_reviewcomment_model.ByComments(ctx, ids)
	if err != nil {
		return err
	}
	for _, c := range comments {
		c.Slithub = rows[c.ID]
	}
	return nil
}

// slithubSetResolved records or clears the resolve time of a thread inside MarkConversation's transaction.
func slithubSetResolved(ctx context.Context, comment *Comment, resolved bool) error {
	if err := comment.LoadIssue(ctx); err != nil {
		return err
	}
	return slithub_reviewcomment_model.SetResolved(ctx, comment.ID, comment.Issue.RepoID, resolved)
}
