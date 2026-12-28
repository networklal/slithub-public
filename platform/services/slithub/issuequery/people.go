// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"slices"
	"strings"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	slithub_grouprole "gitea.dev/models/slithub/grouprole"
	slithub_reviewer "gitea.dev/models/slithub/reviewer"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"

	"xorm.io/builder"
)

// userID resolves a login or @me; 0 names nobody.
func userID(ctx context.Context, doer *user_model.User, name string) (int64, error) {
	if name == meName {
		if doer == nil {
			return 0, nil
		}
		return doer.ID, nil
	}
	u, err := user_model.GetUserByName(ctx, name)
	if user_model.IsErrUserNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	return u.ID, nil
}

// teamID resolves ORG/TEAM; 0 names no team.
func teamID(ctx context.Context, ref teamRef) (int64, error) {
	o, err := userID(ctx, nil, ref.org)
	if err != nil || o == 0 {
		return 0, err
	}
	team, err := organization.GetTeam(ctx, o, ref.team)
	if organization.IsErrTeamNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	return team.ID, nil
}

// visibleUserID is userID for a name the list filters by: a user the doer cannot see is unknown (SR-18).
func visibleUserID(ctx context.Context, doer *user_model.User, name string) (int64, error) {
	if name == meName {
		return userID(ctx, doer, name)
	}
	u, err := user_model.GetUserByName(ctx, name)
	if user_model.IsErrUserNotExist(err) {
		return 0, nil
	} else if err != nil || !user_model.IsUserVisibleToViewer(ctx, u, doer) {
		return 0, err
	}
	return u.ID, nil
}

// visibleTeamID is teamID for a team the doer may know of, as the organisation's team pages decide it: any other
// is unknown (SR-18).
func visibleTeamID(ctx context.Context, doer *user_model.User, ref teamRef) (int64, error) {
	if doer == nil {
		return 0, nil
	}
	org, err := user_model.GetUserByName(ctx, ref.org)
	if user_model.IsErrUserNotExist(err) {
		return 0, nil
	} else if err != nil || !organization.HasOrgOrUserVisible(ctx, org, doer) {
		return 0, err
	}
	team, err := organization.GetTeam(ctx, org.ID, ref.team)
	if organization.IsErrTeamNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	see, err := slithub_grouprole.IsOwner(ctx, doer, org.ID) // site administrators and inherited owners too
	if err == nil && !see {
		var mine organization.TeamList
		mine, err = organization.GetUserOrgTeams(ctx, org.ID, doer.ID)
		see = mine.HasAllRepoAdminAccess() || slices.ContainsFunc(mine, func(t *organization.Team) bool { return t.ID == team.ID })
	}
	if err == nil && !see {
		see, err = team.CanNonMemberReadMeta(ctx, org, doer)
	}
	if err != nil || !see {
		return 0, err
	}
	return team.ID, nil
}

// peopleKeys are the keys whose repeats form a union.
var peopleKeys = []string{"author", "assignee", "mentions", "commenter", "involves", "reviewed-by", "user-review-requested", "review-involves"}

// peopleAndDates adds the people, review and date qualifiers to cond. The sets evaluated in Go come last, so that
// they read only candidates that pass everything else.
func (q Query) peopleAndDates(ctx context.Context, doer *user_model.User, view View, cond builder.Cond) (builder.Cond, error) {
	for _, key := range peopleKeys {
		values := q.values(key)
		if len(values) == 0 {
			continue
		}
		union := builder.NewCond()
		for _, value := range values {
			c, err := personCond(ctx, doer, view, key, value)
			if err != nil {
				return nil, err
			}
			if c != nil {
				union = union.Or(c)
			}
		}
		if !union.IsValid() {
			union = never()
		}
		cond = cond.And(union)
	}
	if view.RepoID == 0 {
		c, err := q.requestedConds(ctx, doer)
		if err != nil {
			return nil, err
		}
		cond = cond.And(c...)
	}

	var decisions []string
	for _, t := range q.tokens {
		switch {
		case isDateKey(t.key):
			cond = cond.And(dateTokenCond(t))
		case t.key == "draft":
			cond = cond.And(draftCond(t.value == "true"))
		case t.key == "review":
			switch t.value {
			case "none":
				_, ruled, err := ruleDecided(ctx, view, cond)
				if err != nil {
					return nil, err
				}
				cond = cond.And(isPullCond(true), builder.NotIn("issue.id", decided(issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject)))
				if len(ruled) > 0 {
					cond = cond.And(builder.NotIn("issue.id", ruled))
				}
			case "changes_requested":
				changes, _, err := ruleDecided(ctx, view, cond)
				if err != nil {
					return nil, err
				}
				rejected := builder.In("issue.id", decided(issues_model.ReviewTypeReject))
				if len(changes) > 0 {
					rejected = builder.Or(rejected, builder.In("issue.id", changes))
				}
				cond = cond.And(isPullCond(true), rejected)
			default:
				decisions = append(decisions, t.value)
			}
		}
	}
	slices.Sort(decisions)
	for _, d := range slices.Compact(decisions) { // each is evaluated over the candidates once
		c, err := decisionCond(ctx, view, cond, d)
		if err != nil {
			return nil, err
		}
		cond = cond.And(c)
	}
	if teams := q.values("team"); len(teams) > 0 {
		c, err := teamCond(ctx, doer, view, cond, teams)
		if err != nil {
			return nil, err
		}
		cond = cond.And(c)
	}
	return cond, nil
}

// requestedConds are the CR03b review request qualifiers on a dashboard; a repository list has them from Apply.
// Like there, several intersect, and a named user counts direct requests only unless it is the doer (A-349).
func (q Query) requestedConds(ctx context.Context, doer *user_model.User) ([]builder.Cond, error) {
	var conds []builder.Cond
	for _, name := range q.users {
		id, err := userID(ctx, doer, name)
		if err != nil {
			return nil, err
		}
		if id == 0 {
			return []builder.Cond{never()}, nil
		}
		conds = append(conds, slithub_reviewer.UserRequestedCond(id, doer != nil && id == doer.ID))
	}
	for _, ref := range q.teams {
		id, err := teamID(ctx, ref)
		if err != nil {
			return nil, err
		}
		if id == 0 {
			return []builder.Cond{never()}, nil
		}
		conds = append(conds, slithub_reviewer.TeamRequestedCond(id))
	}
	return conds, nil
}

func assignedCond(where ...builder.Cond) builder.Cond {
	return builder.In("issue.id", builder.Select("issue_id").From("issue_assignees").Where(builder.And(where...)))
}

// personCond is the condition of one people token; nil when it names nobody.
func personCond(ctx context.Context, doer *user_model.User, view View, key, value string) (builder.Cond, error) {
	if app, ok := strings.CutPrefix(value, "app/"); ok && key == "author" {
		return builder.In("issue.poster_id", builder.Select("bot_id").From("slithub_app").Where(builder.Eq{"lower_name": app})), nil
	}
	if key == "assignee" && value == "*" {
		if !view.OneRepo {
			return nil, nil
		}
		return builder.In("issue.id", builder.Select("issue_id").From("issue_assignees")), nil
	}
	id, err := visibleUserID(ctx, doer, value)
	if err != nil || id == 0 {
		return nil, err
	}
	author := builder.Eq{"issue.poster_id": id}
	assignee := assignedCond(builder.Eq{"assignee_id": id})
	mentioned := builder.In("issue.id", builder.Select("issue_id").From("issue_user").Where(builder.Eq{"uid": id, "is_mentioned": true}))
	commenter := commentCond(builder.Eq{"poster_id": id})
	reviewed := builder.And(isPullCond(true), builder.In("issue.id", builder.Select("issue_id").From("review").Where(builder.And(
		builder.Eq{"reviewer_id": id},
		builder.In("type", issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeComment)))))
	switch key {
	case "author":
		return author, nil
	case "assignee":
		return assignee, nil
	case "mentions":
		return mentioned, nil
	case "commenter":
		return commenter, nil
	case "involves":
		return builder.Or(author, assignee, mentioned, commenter), nil
	case "reviewed-by":
		return reviewed, nil
	case "user-review-requested":
		return slithub_reviewer.UserRequestedCond(id, false), nil
	}
	return builder.Or(reviewed, slithub_reviewer.UserRequestedCond(id, doer != nil && id == doer.ID)), nil // review-involves
}

// draftCond follows the work-in-progress title prefixes, as issues_model.HasWorkInProgressPrefix does (SR-19).
func draftCond(draft bool) builder.Cond {
	wip := builder.NewCond()
	for _, prefix := range setting.Repository.PullRequest.WorkInProgressPrefixes {
		if prefix != "" {
			wip = wip.Or(builder.Like{"LOWER(issue.name)", strings.ToLower(prefix) + "%"})
		}
	}
	switch {
	case !wip.IsValid() && draft:
		return never()
	case !wip.IsValid():
		return isPullCond(true)
	case draft:
		return builder.And(isPullCond(true), wip)
	}
	return builder.And(isPullCond(true), builder.Not{wip})
}
