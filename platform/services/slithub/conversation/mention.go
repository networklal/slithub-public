// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"context"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/references"
)

// AddedMentions returns the users the new text mentions and the old did not, without the doer, users who cannot
// read the issue and users who block the doer (D7). It writes nothing; issue.Repo must be loadable.
func AddedMentions(ctx context.Context, issue *issues_model.Issue, doer *user_model.User, oldContent, newContent string) ([]*user_model.User, error) {
	if err := issue.LoadRepo(ctx); err != nil {
		return nil, err
	}
	resolve := func(content string) ([]*user_model.User, error) {
		return issues_model.ResolveIssueMentionsByVisibility(ctx, issue, doer, references.FindAllMentionsMarkdown(content))
	}
	after, err := resolve(newContent)
	if err != nil || len(after) == 0 {
		return nil, err
	}
	before, err := resolve(oldContent)
	if err != nil {
		return nil, err
	}
	known := map[int64]bool{doer.ID: true}
	for _, u := range before {
		known[u.ID] = true
	}
	var added []*user_model.User
	for _, u := range after {
		if !known[u.ID] && !user_model.IsUserBlockedBy(ctx, doer, u.ID) {
			known[u.ID] = true
			added = append(added, u)
		}
	}
	return added, nil
}

// MentionEdit loads what a notifier of an edited comment needs: the issue with its repository and the users the
// edit newly mentions. It is empty for other comment types and while the review is pending (nothing is sent until
// the review is submitted).
func MentionEdit(ctx context.Context, doer *user_model.User, c *issues_model.Comment, oldContent string) ([]*user_model.User, error) {
	switch c.Type {
	case issues_model.CommentTypeComment:
	case issues_model.CommentTypeCode, issues_model.CommentTypeReview:
		if c.ReviewID != 0 {
			review, err := issues_model.GetReviewByID(ctx, c.ReviewID)
			if err != nil || review.Type == issues_model.ReviewTypePending {
				return nil, err
			}
		}
	default:
		return nil, nil
	}
	if c.Content == oldContent {
		return nil, nil
	}
	if err := c.LoadIssue(ctx); err != nil {
		return nil, err
	}
	return AddedMentions(ctx, c.Issue, doer, oldContent, c.Content)
}
