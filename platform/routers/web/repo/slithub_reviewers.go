// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-03-014

import (
	"sort"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	slithub_reviewer "gitea.dev/services/slithub/reviewer"
)

// slithubApplyReviewerView copies the suggestion, state and uncounted flags of the reviewer sidebar view onto the
// selection items by ID and orders the candidates. It decides nothing (D5).
func slithubApplyReviewerView(ctx *context.Context, d *IssuePageMetaData, reviews issues_model.ReviewList, candidates []*user_model.User) error {
	data := d.ReviewersData
	v, err := slithub_reviewer.Sidebar(ctx, ctx.Repo.GitRepo, d.Issue, reviews, candidates, data.CanChooseReviewer)
	if err != nil {
		return err
	}
	for _, item := range data.CurrentPullReviewers {
		item.SlithubState = v.States[item.Review.ID]
		item.SlithubUncounted = v.Uncounted[item.Review.ID]
	}
	pos := make(map[int64]int, len(v.Order))
	for i, id := range v.Order {
		pos[id] = i
	}
	rank := func(item *repoReviewerSelection) int {
		if i, ok := pos[item.ItemID]; ok {
			return i
		}
		return len(pos)
	}
	for _, item := range data.Reviewers {
		item.SlithubSuggested = v.Suggested[item.ItemID]
	}
	sort.SliceStable(data.Reviewers, func(i, j int) bool { return rank(data.Reviewers[i]) < rank(data.Reviewers[j]) })
	data.SlithubSuggestions = v.Suggestions
	return nil
}
