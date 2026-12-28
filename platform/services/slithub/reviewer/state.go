// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"context"

	issues_model "gitea.dev/models/issues"
)

const (
	StateNotStarted        = "slithub.reviewer.state_not_started"
	StateInProgress        = "slithub.reviewer.state_in_progress"
	StateApproved          = "slithub.reviewer.state_approved"
	StateApprovedUncounted = "slithub.reviewer.state_approved_uncounted"
	StateChangesRequested  = "slithub.reviewer.state_changes_requested"
)

// States gives one locale key per review ID of reviews (D6, R-3). Only the state shows, never a pending review's text.
func States(ctx context.Context, issue *issues_model.Issue, reviews issues_model.ReviewList) (map[int64]string, error) {
	out := make(map[int64]string, len(reviews))
	if len(reviews) == 0 {
		return out, nil
	}
	pending, err := issues_model.FindReviews(ctx, issues_model.FindReviewOptions{
		IssueID: issue.ID, Types: []issues_model.ReviewType{issues_model.ReviewTypePending},
	})
	if err != nil {
		return nil, err
	}
	hasPending := make(map[int64]bool, len(pending))
	for _, p := range pending {
		hasPending[p.ReviewerID] = true
	}
	for _, r := range reviews {
		out[r.ID] = stateOf(r, hasPending)
	}
	return out, nil
}

func stateOf(r *issues_model.Review, hasPending map[int64]bool) string {
	if r.ReviewerTeamID > 0 {
		return StateNotStarted
	}
	switch r.Type {
	case issues_model.ReviewTypeRequest:
		if hasPending[r.ReviewerID] {
			return StateInProgress
		}
	case issues_model.ReviewTypeComment:
		return StateInProgress
	case issues_model.ReviewTypeApprove:
		if !r.Official {
			return StateApprovedUncounted
		}
		return StateApproved
	case issues_model.ReviewTypeReject:
		return StateChangesRequested
	}
	return StateNotStarted
}
