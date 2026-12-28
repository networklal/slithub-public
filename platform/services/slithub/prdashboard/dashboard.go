// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package prdashboard groups the change requests of the personal page (BR-CR-01-023, W18-CR01b D9, D10).
package prdashboard

import (
	"cmp"
	"context"
	"slices"
	"strconv"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"

	"xorm.io/builder"
)

const (
	settingShowDrafts = "slithub.dashboard_show_drafts"
	maxPerSource      = 200 // open change requests read per source (A-50)

	viewList     = "list"
	viewWorkflow = "workflow"
	viewRole     = "role"
)

// Group is one section of a grouped view.
type Group struct {
	Key   string
	Items issues_model.IssueList
}

// Page is what the personal page shows beside the base list.
type Page struct {
	View       string
	ShowDrafts bool
	Groups     []Group
}

// ShowDrafts tells whether uid sees their own drafts; unset means yes.
func ShowDrafts(ctx context.Context, uid int64) (bool, error) {
	v, err := user_model.GetUserSetting(ctx, uid, settingShowDrafts, "true")
	return v != "false", err
}

// SetShowDrafts stores the choice of uid.
func SetShowDrafts(ctx context.Context, uid int64, show bool) error {
	return user_model.SetUserSetting(ctx, uid, settingShowDrafts, strconv.FormatBool(show))
}

// View is the view named by param; anything unknown is the list.
func View(param string) string {
	if param == viewWorkflow || param == viewRole {
		return param
	}
	return viewList
}

// Prepare reads the preference and, for a grouped view, the groups. notOwnDraft applies when drafts are hidden;
// hidden tells which owners this request may not see and is nil when nothing is gated.
func Prepare(ctx context.Context, doer *user_model.User, viewParam string, notOwnDraft builder.Cond, hidden func(ownerID int64) bool) (*Page, error) {
	show, err := ShowDrafts(ctx, doer.ID)
	if err != nil {
		return nil, err
	}
	page := &Page{View: View(viewParam), ShowDrafts: show}
	if page.View == viewList {
		return page, nil
	}
	if show {
		notOwnDraft = nil
	}
	page.Groups, err = Groups(ctx, doer, page.View, notOwnDraft, hidden)
	return page, err
}

// Groups reads the open change requests doer authored, is assigned to or is asked to review, in repositories doer
// can read, and groups them for view. exclude, over issue columns, leaves change requests out; it may be nil.
func Groups(ctx context.Context, doer *user_model.User, view string, exclude builder.Cond, hidden func(ownerID int64) bool) ([]Group, error) {
	access := repo_model.AccessibleRepositoryCondition(doer, unit.TypePullRequests)
	withPulls := builder.In("issue.repo_id", builder.Select("repo_id").From("repo_unit").Where(builder.Eq{"type": unit.TypePullRequests}))
	cond := builder.NewCond().And(access, withPulls, slithub_repodeletion.NotPendingCond("issue.repo_id"))
	if exclude != nil {
		cond = cond.And(exclude)
	}
	if hidden != nil {
		var owners, refused []int64
		if err := db.GetEngine(ctx).Table("repository").Where(access).Distinct("owner_id").Find(&owners); err != nil {
			return nil, err
		}
		for _, id := range owners {
			if hidden(id) {
				refused = append(refused, id)
			}
		}
		if len(refused) > 0 {
			cond = cond.And(builder.NotIn("issue.repo_id", builder.Select("id").From("repository").Where(builder.In("owner_id", refused))))
		}
	}

	id := strconv.FormatInt(doer.ID, 10)
	var items issues_model.IssueList
	seen := map[int64]bool{}
	source := func(set func(*issues_model.IssuesOptions)) (map[int64]bool, error) {
		opts := &issues_model.IssuesOptions{
			Paginator:  &db.ListOptions{Page: 1, PageSize: maxPerSource},
			RepoCond:   cond,
			IsPull:     optional.Some(true),
			IsClosed:   optional.Some(false),
			IsArchived: optional.Some(false),
		}
		set(opts)
		list, err := issues_model.Issues(ctx, opts)
		if err != nil {
			return nil, err
		}
		ids := map[int64]bool{}
		for _, issue := range list {
			ids[issue.ID] = true
			if !seen[issue.ID] {
				seen[issue.ID] = true
				items = append(items, issue)
			}
		}
		return ids, nil
	}
	if _, err := source(func(o *issues_model.IssuesOptions) { o.PosterID = id }); err != nil {
		return nil, err
	}
	assigned, err := source(func(o *issues_model.IssuesOptions) { o.AssigneeID = id })
	if err != nil {
		return nil, err
	}
	requested, err := source(func(o *issues_model.IssuesOptions) { o.ReviewRequestedID = doer.ID })
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b *issues_model.Issue) int {
		return cmp.Or(cmp.Compare(b.CreatedUnix, a.CreatedUnix), cmp.Compare(b.ID, a.ID))
	})
	if _, err := items.LoadRepositories(ctx); err != nil {
		return nil, err
	}
	if view == viewRole {
		return roleGroups(items, requested, assigned, doer.ID), nil
	}
	counts, err := items.GetApprovalCounts(ctx)
	if err != nil {
		return nil, err
	}
	return workflowGroups(items, counts, requested), nil
}

// workflowGroups puts what needs the user first: a pending review request, or changes requested on a change request
// the user authored or is assigned to (every item that is not requested is one of those).
func workflowGroups(items issues_model.IssueList, counts map[int64][]*issues_model.ReviewCount, requested map[int64]bool) []Group {
	groups := []Group{{Key: "attention"}, {Key: "waiting"}, {Key: "approved"}}
	for _, issue := range items {
		var approvals, rejections int64
		for _, c := range counts[issue.ID] {
			switch c.Type {
			case issues_model.ReviewTypeApprove:
				approvals += c.Count
			case issues_model.ReviewTypeReject:
				rejections += c.Count
			}
		}
		i := 1
		switch {
		case requested[issue.ID] || rejections > 0:
			i = 0
		case approvals > 0:
			i = 2
		}
		groups[i].Items = append(groups[i].Items, issue)
	}
	return groups
}

// roleGroups lists each item once, under the first of author, reviewer and assignee that fits.
func roleGroups(items issues_model.IssueList, requested, assigned map[int64]bool, doerID int64) []Group {
	groups := []Group{{Key: "author"}, {Key: "reviewer"}, {Key: "assignee"}}
	for _, issue := range items {
		switch {
		case issue.PosterID == doerID:
			groups[0].Items = append(groups[0].Items, issue)
		case requested[issue.ID]:
			groups[1].Items = append(groups[1].Items, issue)
		case assigned[issue.ID]:
			groups[2].Items = append(groups[2].Items, issue)
		}
	}
	return groups
}
