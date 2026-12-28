// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	approval_model "gitea.dev/models/slithub/approval"
	conversation_model "gitea.dev/models/slithub/conversation" // slithub: BR-CR-04-022
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"

	"xorm.io/builder"
)

// UnresolvedThreads counts the open threads of a change request: the code comments of one submitted review at one
// file and line, outdated and live comments apart; open while the first comment is not marked resolved (RB-13).
func UnresolvedThreads(ctx context.Context, issueID int64) (int, error) {
	var rows []struct {
		ReviewID      int64
		TreePath      string
		Line          int64
		Invalidated   bool
		ResolveDoerID int64
	}
	if err := db.GetEngine(ctx).Table("comment").
		Join("LEFT", "review", "review.id = comment.review_id").
		Where(builder.Eq{"comment.issue_id": issueID, "comment.type": issues_model.CommentTypeCode}.
			And(builder.Or(builder.IsNull{"review.id"}, builder.Neq{"review.type": issues_model.ReviewTypePending}))).
		Select("comment.review_id, comment.tree_path, comment.line, comment.invalidated, comment.resolve_doer_id").
		OrderBy("comment.created_unix, comment.id").
		Find(&rows); err != nil {
		return 0, err
	}
	type key struct {
		review      int64
		path        string
		line        int64
		invalidated bool
	}
	seen, open := map[key]bool{}, 0
	for _, r := range rows {
		k := key{r.ReviewID, r.TreePath, r.Line, r.Invalidated}
		if seen[k] {
			continue
		}
		seen[k] = true
		if r.ResolveDoerID == 0 {
			open++
		}
	}
	timeline, err := conversation_model.CountOpenThreads(ctx, issueID) // slithub: BR-CR-04-022
	if err != nil {                                                    // slithub: BR-CR-04-022
		return 0, err // slithub: BR-CR-04-022
	} // slithub: BR-CR-04-022
	return open + timeline, nil // slithub: BR-CR-04-022
}

// ThreadsBlock returns the open thread count and whether it blocks the merge. A scope error blocks.
func ThreadsBlock(ctx context.Context, pr *issues_model.PullRequest) (n int, block bool, err error) {
	n, err = UnresolvedThreads(ctx, pr.IssueID)
	if err != nil || n == 0 {
		return n, false, err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return n, false, err
	}
	s, err := approval_model.RepoScope(ctx, pr.BaseRepo)
	if err != nil {
		log.Error("mergerule.ThreadsBlock: %v", err)
		return n, true, nil
	}
	return n, registry.Bool(registry.KeyMergeThreadsResolved, s), nil
}
