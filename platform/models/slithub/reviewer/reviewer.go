// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package reviewer holds queries over the review table for the list qualifiers of BR-CR-03-018 (W18-CR03b D9).
package reviewer

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"

	"xorm.io/builder"
)

// requestedCond selects the review rows that are an outstanding request matching who: the latest approve, reject or
// request row of that reviewer is the request (the base condition of the dedicated view).
func requestedCond(who builder.Cond) builder.Cond {
	notDecided := builder.NotExists(builder.Select("1").From("review as r").
		Where(builder.Expr("r.issue_id = review.issue_id AND r.reviewer_id = review.reviewer_id AND r.reviewer_team_id = review.reviewer_team_id AND r.id > review.id").
			And(builder.In("r.type", []issues_model.ReviewType{issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeRequest}))))
	return builder.Eq{"review.type": issues_model.ReviewTypeRequest}.And(who, notDecided)
}

// requestedIssueIDs lists the change requests of repoID with an outstanding review request matching who.
func requestedIssueIDs(ctx context.Context, repoID int64, who, extra builder.Cond) ([]int64, error) {
	cond := builder.Eq{"issue.repo_id": repoID, "issue.is_pull": true}.And(requestedCond(who), extra)
	ids := make([]int64, 0, 10)
	err := db.GetEngine(ctx).Table("review").Distinct("review.issue_id").
		Join("INNER", "issue", "issue.id = review.issue_id").Where(cond).Find(&ids)
	return ids, err
}

// inRequested is the condition over issue columns for the change requests with a request matching who.
func inRequested(who builder.Cond) builder.Cond {
	return builder.And(builder.Eq{"issue.is_pull": true},
		builder.In("issue.id", builder.Select("review.issue_id").From("review").Where(requestedCond(who))))
}

func userWho(userID int64, withTeams bool) builder.Cond {
	who := builder.Cond(builder.Eq{"review.reviewer_id": userID})
	if withTeams {
		who = builder.Or(who, builder.In("review.reviewer_team_id",
			builder.Select("team_user.team_id").From("team_user").Where(builder.Eq{"team_user.uid": userID})))
	}
	return who
}

// TeamRequestedIssueIDs lists the change requests of repoID with an outstanding review request to the team.
func TeamRequestedIssueIDs(ctx context.Context, repoID, teamID int64) ([]int64, error) {
	return requestedIssueIDs(ctx, repoID, builder.Eq{"review.reviewer_team_id": teamID}, builder.NewCond())
}

// TeamRequestedCond is TeamRequestedIssueIDs as a condition over every repository.
func TeamRequestedCond(teamID int64) builder.Cond {
	return inRequested(builder.Eq{"review.reviewer_team_id": teamID})
}

// UserRequestedIssueIDs lists the change requests of repoID that userID is asked to review, not authored by userID.
// withTeams adds the requests to the teams of userID (the dedicated view); without it only direct requests count.
func UserRequestedIssueIDs(ctx context.Context, repoID, userID int64, withTeams bool) ([]int64, error) {
	return requestedIssueIDs(ctx, repoID, userWho(userID, withTeams), builder.Neq{"issue.poster_id": userID})
}

// UserRequestedCond is UserRequestedIssueIDs as a condition over every repository.
func UserRequestedCond(userID int64, withTeams bool) builder.Cond {
	return builder.And(builder.Neq{"issue.poster_id": userID}, inRequested(userWho(userID, withTeams)))
}
