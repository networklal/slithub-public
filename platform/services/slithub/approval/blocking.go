// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package approval holds the services of contract W18-CR04a: the blocking reviewer names of the merge box, the
// merge override record, approve and revoke on the change request page, and the approval settings block. Nothing
// under models/, services/pull, services/issue, services/slithub/setting or services/slithub/reviewer imports it.
package approval

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/optional"
)

// BlockingReviewers lists the logins of the reviewers whose undismissed, official Request changes review blocks
// the merge (the set MergeBlockedByRejectedReview counts): distinct, sorted by name (D1).
func BlockingReviewers(ctx context.Context, pr *issues_model.PullRequest) ([]string, error) {
	reviews, err := issues_model.FindReviews(ctx, issues_model.FindReviewOptions{
		ListOptions: db.ListOptionsAll,
		IssueID:     pr.IssueID,
		Types:       []issues_model.ReviewType{issues_model.ReviewTypeReject},
		Dismissed:   optional.Some(false),
	})
	if err != nil {
		return nil, err
	}
	official := reviews[:0:0]
	for _, r := range reviews {
		if r.Official {
			official = append(official, r)
		}
	}
	if err := official.LoadReviewers(ctx); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range official {
		if r.Reviewer != nil && !slices.Contains(names, r.Reviewer.Name) {
			names = append(names, r.Reviewer.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}
