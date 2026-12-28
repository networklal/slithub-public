// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"context"

	issues_model "gitea.dev/models/issues"
	approval_model "gitea.dev/models/slithub/approval"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
)

// SidebarView is what the reviewer sidebar shows beyond the base: suggestions, states, the uncounted group (D5).
// It works on IDs only; the router wiring copies them onto its own item type.
type SidebarView struct {
	Order       []int64 // candidate user IDs in display order: suggested first, then the input order
	Suggested   map[int64]bool
	Suggestions []*user_model.User // suggested users with no outstanding request (one-click block)
	States      map[int64]string   // locale key per review ID
	Uncounted   map[int64]bool     // per review ID: an approval that does not count
}

// Sidebar builds the view. issue is nil on the compare page of a new change request: no reviews, no suggestions.
func Sidebar(ctx context.Context, gitRepo *git.Repository, issue *issues_model.Issue, reviews issues_model.ReviewList, candidates []*user_model.User, canChoose bool) (*SidebarView, error) {
	v := &SidebarView{Suggested: map[int64]bool{}, States: map[int64]string{}, Uncounted: map[int64]bool{}}
	var suggested []int64
	if canChoose && issue != nil && issue.IsPull && !issue.IsClosed && issue.PullRequest != nil && !issue.PullRequest.HasMerged {
		var err error
		if suggested, err = Suggest(ctx, gitRepo, issue.PullRequest, candidates); err != nil {
			return nil, err
		}
	}
	byID := make(map[int64]*user_model.User, len(candidates))
	for _, c := range candidates {
		byID[c.ID] = c
	}
	requested := map[int64]bool{}
	preventAuthor := false
	if issue != nil && issue.PosterID > 0 {
		if err := issue.LoadRepo(ctx); err != nil {
			return nil, err
		}
		preventAuthor = approval_model.PreventAuthor(ctx, issue.Repo) // slithub: BR-CR-04-017
	}
	for _, r := range reviews {
		if r.ReviewerTeamID == 0 && r.Type == issues_model.ReviewTypeRequest {
			requested[r.ReviewerID] = true
		}
		if r.Type == issues_model.ReviewTypeApprove && (!r.Official || (preventAuthor && r.ReviewerID == issue.PosterID)) { // slithub: BR-CR-04-017
			v.Uncounted[r.ID] = true
		}
	}
	for _, id := range suggested {
		v.Suggested[id] = true
		v.Order = append(v.Order, id)
		if !requested[id] {
			v.Suggestions = append(v.Suggestions, byID[id])
		}
	}
	for _, c := range candidates {
		if !v.Suggested[c.ID] {
			v.Order = append(v.Order, c.ID)
		}
	}
	if issue != nil {
		var err error
		if v.States, err = States(ctx, issue, reviews); err != nil {
			return nil, err
		}
	}
	return v, nil
}
