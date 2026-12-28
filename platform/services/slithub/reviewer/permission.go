// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package reviewer holds the slithub review rules of BR-CR-03-014, -017 and -020 (contract W18-CR03b).
// services/issue imports it, so it imports only models and modules (never services, routers or modules/templates).
package reviewer

import (
	"context"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// CanChangeRequests tells whether doer may add or remove review requests of the repository's change requests:
// a site administrator, or a doer with write access to the pull-request unit (D1, R-1).
func CanChangeRequests(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) bool {
	if doer == nil {
		return false
	}
	if doer.IsAdmin {
		return true
	}
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		log.Error("GetDoerRepoPermission: %v", err)
		return false
	}
	return p.CanWrite(unit.TypePullRequests)
}

// AuthorMayReRequest is true when doer is the author of an open change request and review is a user review of
// type approve, reject or comment: the re-request isValidReviewRequest keeps allowing (D1b).
func AuthorMayReRequest(doer *user_model.User, issue *issues_model.Issue, review *issues_model.Review) bool {
	if doer == nil || issue == nil || review == nil || doer.ID != issue.PosterID || issue.OriginalAuthorID != 0 {
		return false
	}
	if issue.IsClosed || (issue.PullRequest != nil && issue.PullRequest.HasMerged) || (issue.Repo != nil && issue.Repo.IsArchived) {
		return false
	}
	if review.ReviewerID == 0 || review.ReviewerTeamID != 0 {
		return false
	}
	switch review.Type {
	case issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeComment:
		return true
	}
	return false
}
