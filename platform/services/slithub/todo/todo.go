// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package todo is the to-do list of a user (BR-SEARCH-04-027, BR-SEARCH-04-029). A to-do is a notification row of the
// user (contract W18-SEARCH0405 D2): unread or pinned is "To Do", read is "Done".
package todo

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_oauthapproval "gitea.dev/models/slithub/oauthapproval"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/services/notifications"
	notify_service "gitea.dev/services/notify"

	"xorm.io/builder"
)

// Robustness constants (not settings): caps that keep one request small (SEC-05).
const (
	MaxOrgs     = 50  // organisations scanned for access requests
	MaxRequests = 50  // access requests listed on one page
	MaxIDs      = 100 // IDs read by one bulk action
	MaxRepos    = 50  // repositories offered by the filter
	markerKey   = "slithub_todo_added"
)

// ErrNoAccess is answered when the doer may not read the item.
var ErrNoAccess = errors.New("no access to the item")

// ---- list options ----

type notPending struct {
	db.FindOptions
	page, size int
	paged      bool
}

// NotPending limits opts to the notifications of repositories without a pending deletion (A-379 item 6). Paging and
// order are forwarded.
func NotPending(opts db.FindOptions) db.FindOptions { return notPending{FindOptions: opts} }

// NotPendingPage is NotPending with the given page.
func NotPendingPage(opts db.FindOptions, page, size int) db.FindOptions {
	return notPending{FindOptions: opts, page: page, size: size, paged: true}
}

func (o notPending) ToConds() builder.Cond {
	return builder.And(o.FindOptions.ToConds(), slithub_repodeletion_model.NotPendingCond("notification.repo_id"))
}

func (o notPending) GetPage() int {
	if o.paged {
		return o.page
	}
	return o.FindOptions.GetPage()
}

func (o notPending) GetPageSize() int {
	if o.paged {
		return o.size
	}
	return o.FindOptions.GetPageSize()
}

// RepoIDs lists at most MaxRepos distinct repository IDs of the notifications matching opts.
func RepoIDs(ctx context.Context, opts db.FindOptions) ([]int64, error) {
	var ids []int64
	err := db.GetEngine(ctx).Table("notification").Where(opts.ToConds()).Distinct("notification.repo_id").
		OrderBy("notification.repo_id").Limit(MaxRepos).Find(&ids)
	return ids, err
}

// ReadableRepo answers repo when the doer may see it and it is not pending deletion, else nil.
func ReadableRepo(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (*repo_model.Repository, error) {
	if repo == nil {
		return nil, nil
	}
	pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID)
	if err != nil || pending {
		return nil, err
	}
	p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, doer)
	if err != nil || !p.HasAnyUnitAccessOrPublicAccess() {
		return nil, err
	}
	return repo, nil
}

// ---- manual add and done (027) ----

// Add makes the issue a to-do of the doer: the row is created, or set unread when it was read (a pinned row stays
// pinned). It answers false without error when nothing was written (the repository is muted, RS-18).
func Add(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) (bool, error) {
	if err := issue.LoadRepo(ctx); err != nil {
		return false, err
	}
	p, err := access_model.GetIndividualUserRepoPermission(ctx, issue.Repo, doer)
	if err != nil {
		return false, err
	}
	if !p.CanRead(unitOf(issue)) {
		return false, ErrNoAccess
	}
	ids, err := activities_model.CreateOrUpdateIssueNotifications(ctx, issue.ID, 0, doer.ID, doer.ID)
	if err != nil {
		return false, err
	}
	if !slices.Contains(ids, doer.ID) {
		return false, nil
	}
	notify_service.NotificationCountChange(ctx, doer.ID)
	return true, nil
}

func unitOf(issue *issues_model.Issue) unit.Type {
	if issue.IsPull {
		return unit.TypePullRequests
	}
	return unit.TypeIssues
}

// Done completes the doer's to-do of the issue; no row or a read row is no change.
func Done(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) error {
	n, err := activities_model.GetIssueNotification(ctx, doer.ID, issue.ID)
	if err != nil {
		return err
	}
	if n.ID == 0 || n.Status == activities_model.NotificationStatusRead {
		return nil
	}
	_, err = notifications.SetNotificationStatus(ctx, n.ID, doer, activities_model.NotificationStatusRead)
	return err
}

// MarkAdded keeps in the session that the doer just added the issue, so the redirect to its page does not read it.
func MarkAdded(sess session.RawStore, issueID int64) {
	if sess != nil {
		if err := sess.Set(markerKey, strconv.FormatInt(issueID, 10)); err != nil {
			log.Error("slithub to-do marker of issue %d: %v", issueID, err)
		}
	}
}

// MarkViewed is the read of an issue page by the doer. A page right after a manual add is not a read of the
// notification (the one-time marker); it still updates the issue-user row. A change request page reads at two sites,
// so the first one that consumes the marker leaves a flag in data for the other.
func MarkViewed(ctx context.Context, data map[string]any, sess session.RawStore, doerID, issueID int64) error {
	skip := data[markerKey] == issueID
	if !skip && sess != nil {
		if v, _ := sess.Get(markerKey).(string); v == strconv.FormatInt(issueID, 10) {
			if err := sess.Delete(markerKey); err != nil {
				log.Error("slithub to-do marker of issue %d: %v", issueID, err)
			} else {
				data[markerKey] = issueID
				skip = true
			}
		}
	}
	if skip {
		return issues_model.UpdateIssueUserByRead(ctx, doerID, issueID)
	}
	return notifications.SetIssueReadBy(ctx, issueID, doerID)
}

// PrepareSidebar tells the issue sidebar whether the doer has a pending to-do on the issue.
func PrepareSidebar(ctx context.Context, data map[string]any, doer *user_model.User, issue *issues_model.Issue) {
	if doer == nil {
		return
	}
	n, err := activities_model.GetIssueNotification(ctx, doer.ID, issue.ID)
	if err != nil {
		log.Error("slithub to-do sidebar of user %d: %v", doer.ID, err)
		return
	}
	data["SlithubTodoPending"] = n.ID != 0 && n.Status != activities_model.NotificationStatusRead
}

// ---- bulk (029) ----

// Bulk sets the doer's own notifications among ids (at most MaxIDs) done or, for restore, unread again.
func Bulk(ctx context.Context, doer *user_model.User, ids []int64, restore bool) error {
	if len(ids) > MaxIDs {
		ids = ids[:MaxIDs]
	}
	if len(ids) == 0 {
		return nil
	}
	nl, err := activities_model.GetNotificationsByIDs(ctx, ids, doer.ID)
	if err != nil {
		return err
	}
	status := activities_model.NotificationStatusRead
	if restore {
		status = activities_model.NotificationStatusUnread
	}
	_, err = notifications.SetManyNotificationStatuses(ctx, nl, doer, status)
	return err
}

// ---- access requests (027, RS-17) ----

// Request is one pending application access request of a member to an organisation the doer owns.
type Request struct {
	Member string
	App    string
	Org    string
}

// AccessRequests lists the pending requests of the organisations the doer owns, groups they own by inheritance
// included (at most MaxOrgs scanned, at most MaxRequests listed, one query). An organisation for which refused answers
// true (SSO, IP allow list; the web boundary builds it, BR-IAM-03-008) is left out (RS-17). A nil refused fails closed.
func AccessRequests(ctx context.Context, doer *user_model.User, refused func(orgID int64) bool) ([]*Request, error) {
	candidates, err := ownedOrgIDs(ctx, doer)
	if err != nil {
		return nil, err
	}
	var orgIDs []int64
	for _, id := range candidates {
		if refused != nil && !refused(id) {
			orgIDs = append(orgIDs, id)
		}
	}
	if len(orgIDs) == 0 {
		return nil, nil
	}
	var found []struct {
		OrgID       int64
		RequesterID int64
		AppName     string
	}
	// A pending request: no decision row, or a pending one. A row of a deleted application is left out by the join.
	if err := db.GetEngine(ctx).Table("slithub_oauth_app_request").Alias("r").
		Select("r.org_id AS org_id, r.requester_id AS requester_id, a.name AS app_name").
		Join("INNER", "oauth2_application a", "a.id = r.app_id").
		Join("LEFT", "slithub_oauth_app_approval p", "p.org_id = r.org_id AND p.app_id = r.app_id").
		In("r.org_id", orgIDs).And("(p.id IS NULL OR p.state = ?)", slithub_oauthapproval.StatePending).
		OrderBy("r.org_id, r.created_unix, r.id").Limit(MaxRequests).Find(&found); err != nil {
		return nil, err
	}
	userIDs := map[int64]bool{}
	for _, f := range found {
		userIDs[f.OrgID], userIDs[f.RequesterID] = true, true
	}
	users, err := user_model.GetUserByIDs(ctx, slices.Collect(maps.Keys(userIDs)))
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(users))
	for _, u := range users {
		names[u.ID] = u.Name
	}
	var out []*Request
	for _, f := range found {
		if member, ok := names[f.RequesterID]; ok && names[f.OrgID] != "" { // a deleted requester is skipped
			out = append(out, &Request{Member: member, App: f.AppName, Org: names[f.OrgID]})
		}
	}
	return out, nil
}

// ownedOrgIDs lists at most MaxOrgs organisations the doer owns: those whose owner team holds the user, then (not for a
// restricted user, and not every organisation for a site administrator) their subgroups, breadth first, because an
// owner of a group owns its subgroups (grouprole InheritsOwner).
func ownedOrgIDs(ctx context.Context, doer *user_model.User) ([]int64, error) {
	var ids []int64
	err := db.GetEngine(ctx).Table("team_user").Join("INNER", "team", "team.id = team_user.team_id").
		Where("team_user.uid = ? AND team.authorize = ?", doer.ID, perm.AccessModeOwner).
		Distinct("team_user.org_id").OrderBy("team_user.org_id").Limit(MaxOrgs).Find(&ids)
	if err != nil || doer.IsRestricted {
		return ids, err
	}
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		seen[id] = true
	}
	// Each parent is read by one bounded query (lower segment order, at most MaxOrgs rows), so the work does not
	// grow with the number of siblings; the loop stops as soon as MaxOrgs organisations are collected.
	for i := 0; i < len(ids) && len(ids) < MaxOrgs; i++ {
		children, err := subgroupIDs(ctx, ids[i], MaxOrgs)
		if err != nil {
			return nil, err
		}
		for _, c := range children {
			if len(ids) >= MaxOrgs {
				break
			}
			if !seen[c] {
				seen[c] = true
				ids = append(ids, c)
			}
		}
	}
	return ids, nil
}

// subgroupIDs reads at most limit direct subgroups of a parent in lower segment order (one indexed query).
func subgroupIDs(ctx context.Context, parentID int64, limit int) ([]int64, error) {
	var children []int64
	err := db.GetEngine(ctx).Table("slithub_group_tree").Where("parent_id = ?", parentID).
		OrderBy("lower_segment, org_id").Cols("org_id").Limit(limit).Find(&children)
	return children, err
}

// FilterUnits drops the rows whose own page the doer may not open: an issue or change request row needs the issues or
// pull requests unit, a commit row (failed pipeline) needs the Actions unit (BR-SEARCH-04-029, 029-C10/C13). Other
// rows stay. One permission is read per repository; a read error drops the row (fail closed).
func FilterUnits(ctx context.Context, doer *user_model.User, nl activities_model.NotificationList) activities_model.NotificationList {
	perms := map[int64]access_model.Permission{}
	out := make(activities_model.NotificationList, 0, len(nl))
	for _, n := range nl {
		var need unit.Type
		switch n.Source {
		case activities_model.NotificationSourceIssue:
			need = unit.TypeIssues
		case activities_model.NotificationSourcePullRequest:
			need = unit.TypePullRequests
		case activities_model.NotificationSourceCommit:
			need = unit.TypeActions
		default:
			out = append(out, n)
			continue
		}
		p, ok := perms[n.RepoID]
		if !ok {
			var err error
			if n.Repository == nil {
				err = errors.New("repository not loaded")
			} else if p, err = access_model.GetIndividualUserRepoPermission(ctx, n.Repository, doer); err != nil {
				log.Error("slithub to-do unit access of repository %d: %v", n.RepoID, err)
			}
			if err != nil {
				p = access_model.Permission{}
			}
			perms[n.RepoID] = p
		}
		if p.CanRead(need) {
			out = append(out, n)
		}
	}
	return out
}
