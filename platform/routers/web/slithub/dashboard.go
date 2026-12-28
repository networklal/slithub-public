// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	repo_model "gitea.dev/models/repo"
	slithub_dashboard_model "gitea.dev/models/slithub/dashboard"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/services/context"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"

	"xorm.io/builder"
)

// dashboardFilter is the dashboard part of a /repo/search request (contract W18-REPO0407 D3a).
type dashboardFilter struct {
	Mode, Role, Language, Sort string
	OwnerID                    int64
}

// gated reports a filter the base search does not have; those lists ask the SSO and IP rules of each owner (A-386 item 2).
func (f dashboardFilter) gated() bool {
	switch f.Mode {
	case "personal", "starred", "admin", "contributed", "archived":
		return true
	}
	return f.Role != "" || f.OwnerID != 0 || f.Language != ""
}

// apply narrows opts for doerID (0 = anonymous). It returns the message of a refused value. Every doer based
// condition uses the signed-in doer, never a form user ID, and the access conditions of the search stay.
func (f dashboardFilter) apply(opts *repo_model.SearchRepoOptions, doerID int64) string {
	cond := builder.NewCond()
	switch f.Mode {
	case "personal", "starred", "admin", "contributed", "archived":
		if doerID == 0 {
			return "Sign-in required for this filter"
		}
	}
	if (f.Mode == "admin" || f.Mode == "starred" || f.Mode == "contributed") && opts.TeamID != 0 {
		opts.TeamID = 0
	}
	switch f.Mode {
	case "personal":
		opts.OwnerID, opts.Collaborate = doerID, optional.Some(false)
	case "starred":
		opts.OwnerID, opts.StarredByID = 0, doerID
	case "admin":
		opts.OwnerID, cond = 0, cond.And(slithub_dashboard_model.AdminCond(doerID))
	case "contributed":
		opts.OwnerID, cond = 0, cond.And(slithub_dashboard_model.ContributedCond(doerID))
	case "archived":
		opts.Archived = optional.Some(true)
	}
	if f.Role != "" {
		if doerID == 0 {
			return "Sign-in required for this filter"
		}
		c, ok := slithub_dashboard_model.RoleCond(doerID, f.Role)
		if !ok {
			return "Invalid role: " + f.Role
		}
		cond = cond.And(c)
	}
	if f.OwnerID != 0 {
		cond = cond.And(builder.Eq{"`repository`.owner_id": f.OwnerID})
	}
	opts.Language = f.Language
	if f.Sort == "relevance" {
		opts.SlithubRelevance = true
		opts.OrderBy = repo_model.OrderByMap["desc"]["updated"]
	}
	if cond.IsValid() {
		opts.SlithubCond = cond
	}
	return ""
}

// DashboardSearch applies the dashboard modes and filters to the repository search. It answers 422 and returns false
// on a refused value.
func DashboardSearch(ctx *context.Context, opts *repo_model.SearchRepoOptions, mode string) bool {
	f := dashboardFilter{
		Mode: mode, Role: ctx.FormString("role"), Language: ctx.FormString("language"),
		Sort: ctx.FormString("sort"), OwnerID: ctx.FormInt64("owner_id"),
	}
	var doerID int64
	if ctx.Doer != nil {
		doerID = ctx.Doer.ID
	}
	if msg := f.apply(opts, doerID); msg != "" {
		ctx.HTTPError(http.StatusUnprocessableEntity, msg)
		return false
	}
	if f.gated() {
		visible := slithub_ssoenforce.VisibleRepoOwners(ctx, ctx.Data, ctx.Session, ctx.Doer, repo_model.SearchRepositoryCondition(*opts))
		if visible != nil {
			if opts.SlithubCond != nil {
				visible = visible.And(opts.SlithubCond)
			}
			opts.SlithubCond = visible
		}
	}
	return true
}

// DashboardLanguages lists the languages of the dashboard filter: those of the repositories the "All" tab lists.
func DashboardLanguages(ctx *context.Context, owner *user_model.User) []string {
	if owner == nil || ctx.Doer == nil {
		return []string{}
	}
	cond := repo_model.SearchRepositoryCondition(repo_model.SearchRepoOptions{Actor: ctx.Doer, OwnerID: owner.ID, Private: true})
	if visible := slithub_ssoenforce.VisibleRepoOwners(ctx, ctx.Data, ctx.Session, ctx.Doer, cond); visible != nil {
		cond = cond.And(visible)
	}
	langs, err := slithub_dashboard_model.Languages(ctx, cond)
	if err != nil {
		log.Error("slithub dashboard languages of user %d: %v", owner.ID, err)
		return []string{}
	}
	return langs
}
