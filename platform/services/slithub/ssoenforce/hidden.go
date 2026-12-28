// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"xorm.io/builder"
)

// Gated reports whether the list views must ask Refuse: some unit enforces SSO or some IP allow list holds an entry
// (contract S47 Reading (c), BR-ORG-04-018). The query filter of X17-04 (VisibleNotifications) uses it too.
func Gated(ctx context.Context) bool {
	return slithub_ssoenforce_model.AnyEnforced(ctx) || slithub_ipallow.AnyList(ctx)
}

// Hidden returns the predicate that decides whether a resource of ownerID is hidden from a request with data and
// doer: Refuse would refuse it (contract X13 4.9, D-103). Answers are memoized per owner; always false while no
// unit enforces and no IP allow list holds an entry.
func Hidden(ctx context.Context, data map[string]any, doer *user_model.User) func(ownerID int64) bool {
	return hidden(ctx, data, nil, doer)
}

// hidden is Hidden with the web session considered (contract X16 4.5).
func hidden(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User) func(ownerID int64) bool {
	if !Gated(ctx) { // slithub: BR-ORG-04-018
		return func(int64) bool { return false }
	}
	seen := map[int64]bool{}
	return func(ownerID int64) bool {
		h, ok := seen[ownerID]
		if !ok {
			h = Refuse(ctx, Request{Data: data, Session: sess, Doer: doer, OwnerID: ownerID}) != nil
			seen[ownerID] = h
		}
		return h
	}
}

// HiddenWeb is Hidden for a web request, with its session considered (W18-SEARCH01a, A-414 8).
func HiddenWeb(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User) func(ownerID int64) bool {
	return hidden(ctx, data, sess, doer)
}

// FilterRepoIDs drops the repository IDs whose owner refuses the request (BR-ORG-04-018, SEC-S33a): the code search
// entry points, which hold IDs and no repositories. It returns ids unchanged while nothing is gated; an error
// returns nil, so the caller never searches an unfiltered list.
func FilterRepoIDs(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, ids []int64) ([]int64, error) {
	if !Gated(ctx) || len(ids) == 0 {
		return ids, nil
	}
	owners, err := slithub_ssoenforce_model.RepoOwners(ctx, ids)
	if err != nil {
		return nil, err
	}
	isHidden := hidden(ctx, data, sess, doer)
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if owner, ok := owners[id]; ok && !isHidden(owner) {
			out = append(out, id)
		}
	}
	return out, nil
}

// FilterRepos drops the repositories hidden from the request (4.9).
func FilterRepos(ctx context.Context, data map[string]any, doer *user_model.User, repos []*repo_model.Repository) []*repo_model.Repository {
	hidden := Hidden(ctx, data, doer)
	out := repos[:0]
	for _, r := range repos {
		if !hidden(r.OwnerID) {
			out = append(out, r)
		}
	}
	return out
}

// FilterIssues drops the issues whose repository is hidden from the request; an issue whose repository cannot be
// loaded is dropped (fail closed, 4.9).
func FilterIssues(ctx context.Context, data map[string]any, doer *user_model.User, issues issues_model.IssueList) issues_model.IssueList {
	if !Gated(ctx) { // slithub: BR-ORG-04-018
		return issues
	}
	hidden := Hidden(ctx, data, doer)
	out := issues[:0]
	for _, is := range issues {
		if err := is.LoadRepo(ctx); err != nil || hidden(is.Repo.OwnerID) {
			continue
		}
		out = append(out, is)
	}
	return out
}

// FilterNotifications drops the notifications whose repository is hidden from the request; a notification without
// a loaded repository is dropped (fail closed, 4.9).
func FilterNotifications(ctx context.Context, data map[string]any, doer *user_model.User, nl activities_model.NotificationList) activities_model.NotificationList {
	if !Gated(ctx) { // slithub: BR-ORG-04-018
		return nl
	}
	hidden := Hidden(ctx, data, doer)
	out := nl[:0]
	for _, n := range nl {
		if n.Repository == nil || hidden(n.Repository.OwnerID) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// FilterNotificationsWeb is FilterNotifications for a web request, with its session considered (contract X16 4.5,
// D-149).
func FilterNotificationsWeb(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, nl activities_model.NotificationList) activities_model.NotificationList {
	if !Gated(ctx) { // slithub: BR-ORG-04-018
		return nl
	}
	isHidden := hidden(ctx, data, sess, doer)
	out := nl[:0]
	for _, n := range nl {
		if n.Repository == nil || isHidden(n.Repository.OwnerID) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// VisibleNotificationCount answers the number of the doer's notifications in status whose repository owner is visible
// to the web request, and total, the count of all of them, while nothing enforces. While a unit enforces, total is
// never answered: it was read before the visibility was decided. A lookup error answers 0 (fail closed, contract X16 4.5).
func VisibleNotificationCount(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, total int64, status activities_model.NotificationStatus) int64 {
	if doer == nil || total == 0 || !Gated(ctx) { // slithub: BR-ORG-04-018
		return total
	}
	n, err := db.Count[activities_model.Notification](ctx, VisibleNotifications(ctx, data, sess, doer, activities_model.FindNotificationOptions{
		UserID: doer.ID,
		Status: []activities_model.NotificationStatus{status},
	}))
	if err != nil {
		log.Error("slithub notification count of user %d: %v", doer.ID, err)
		return 0
	}
	return n
}

// VisibleNotifications answers opts limited in the query to the notifications of visible owners, so a page is full
// and a count never includes what an enforcing unit hides (contract X17 4.4, D-149). The owners are those of the
// notifications matching opts; a lookup error matches nothing (fail closed, Default of section 2).
//
// The condition names the owners found visible, not the hidden ones: the lookup and the caller's query are separate
// reads, and a notification that arrives between them for an owner not yet looked at must stay out (SEC-S33a). A
// caller that counts and lists uses one answer for both.
func VisibleNotifications(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, opts activities_model.FindNotificationOptions) db.FindOptions {
	if doer == nil || !Gated(ctx) { // slithub: BR-ORG-04-018
		return opts
	}
	owners, err := slithub_ssoenforce_model.NotificationOwnerIDsWhere(ctx, opts.ToConds())
	if err != nil {
		log.Error("slithub notification owners of user %d: %v", doer.ID, err)
		return notificationsWhere{opts, builder.Expr("1 = 0")}
	}
	isHidden := hidden(ctx, data, sess, doer)
	visible := make([]int64, 0, len(owners))
	for _, o := range owners {
		if !isHidden(o) {
			visible = append(visible, o)
		}
	}
	return notificationsWhere{opts, slithub_ssoenforce_model.OfOwners(visible)}
}

// notificationsWhere is FindNotificationOptions with one more condition; paging and order are the embedded ones.
type notificationsWhere struct {
	activities_model.FindNotificationOptions
	extra builder.Cond
}

func (o notificationsWhere) ToConds() builder.Cond {
	return o.FindNotificationOptions.ToConds().And(o.extra)
}
