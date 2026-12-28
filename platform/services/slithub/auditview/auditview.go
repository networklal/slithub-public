// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package auditview resolves the scoped audit views, the audit API and the audit exports (contract S16, 10-GOV-02).
package auditview

import (
	"context"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_checksource "gitea.dev/services/slithub/checksource"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_repository "gitea.dev/services/slithub/repository"

	"xorm.io/builder"
)

// The four view scopes (contract S16 section 2 Reading (a)).
const (
	ViewInstance = "instance"
	ViewGroup    = "group"
	ViewProject  = "project"
	ViewUser     = "user"
)

// Views lists the view scopes in their catalogue order.
var Views = []string{ViewInstance, ViewGroup, ViewProject, ViewUser}

// Filter is one view's query: the scope and the filters of the page, the export or the API (IDs, no names).
type Filter struct {
	View                         string
	ScopeID                      int64
	Action, ActionPrefix, Origin string
	ActorID, GroupID, RepoID     int64
	Since, Until                 int64  // unix seconds, 0 = unset
	Include                      string // all (""), git, web or -git (contract S40 4.3, BR-GOV-02-009)
}

// Values of Filter.Include.
const (
	IncludeAll    = "all"
	IncludeGit    = "git"
	IncludeWeb    = "web"
	IncludeNotGit = "-git"
)

// gitActions lists the actions of category git (text before the first "_", S16 006 #4): git_fetch, git_push and
// the git_hook_* events.
func gitActions() []string {
	var names []string
	for _, a := range audit_model.AllActions() {
		if strings.HasPrefix(string(a), "git_") {
			names = append(names, string(a))
		}
	}
	return names
}

var ActionAuditEventsExport = audit_model.Define("audit_events_export", "Exported audit events of {scope}.")

// subtree returns the group and every descendant, breadth-first (F5).
func subtree(orgID int64) []int64 {
	ids := []int64{orgID}
	for i := 0; i < len(ids); i++ {
		for _, c := range grouptree.Children(ids[i]) {
			ids = append(ids, c.OrgID)
		}
	}
	return ids
}

// subtreeCond matches the events of a group subtree: organisation-scoped events of the groups and repository-scoped
// events of their repositories (the stream worker's rule, services/slithub/stream/deliver.go).
func subtreeCond(orgID int64) builder.Cond {
	ids := subtree(orgID)
	return builder.And(builder.Eq{"scope_type": audit_model.ScopeOrganization}, builder.In("scope_id", ids)).
		Or(builder.And(builder.Eq{"scope_type": audit_model.ScopeRepository},
			builder.In("scope_id", builder.Select("id").From("repository").Where(builder.In("owner_id", ids)))))
}

// Resolve checks that doer may open the view (point 4) and builds its query; the own-only rule is part of the SQL
// condition, so it applies before paging. No right: util.ErrNotExist (instance: util.ErrPermissionDenied).
func Resolve(ctx context.Context, doer *user_model.User, f *Filter) (*audit_model.EventSearchOptions, error) {
	if doer == nil {
		return nil, util.ErrNotExist
	}
	opts := &audit_model.EventSearchOptions{
		Action: audit_model.Action(f.Action), ActionPrefix: audit_model.Action(f.ActionPrefix),
		Origin: audit_model.Origin(f.Origin), ActorID: f.ActorID, Sort: audit_model.SortTimestampDesc,
	}
	ownOnly := false
	cond := builder.NewCond()
	if names := aliases(f.Action); f.Action != "" && len(names) > 1 {
		opts.Action = ""
		cond = cond.And(builder.In("action", names))
	}
	switch f.View {
	case ViewInstance:
		if !MayReadInstance(ctx, doer) {
			return nil, util.ErrPermissionDenied
		}
	case ViewGroup:
		org, err := organization.GetOrgByID(ctx, f.ScopeID)
		if organization.IsErrOrgNotExist(err) || user_model.IsErrUserNotExist(err) {
			return nil, util.ErrNotExist
		} else if err != nil {
			return nil, err
		}
		owner, err := grouprole.IsOwner(ctx, doer, org.ID)
		if err != nil {
			return nil, err
		}
		if !owner {
			member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID)
			if err != nil {
				return nil, err
			}
			if !member {
				return nil, util.ErrNotExist
			}
			ownOnly = true
		}
		cond = cond.And(subtreeCond(org.ID))
	case ViewProject:
		repo, err := repo_model.GetRepositoryByID(ctx, f.ScopeID)
		if repo_model.IsErrRepoNotExist(err) {
			return nil, util.ErrNotExist
		} else if err != nil {
			return nil, err
		}
		perm, err := slithub_repository.Readable(ctx, doer, false, repo)
		if err != nil {
			return nil, err
		}
		ownOnly = !perm.IsAdmin()
		opts.ScopeType, opts.ScopeID = audit_model.ScopeRepository, repo.ID
	case ViewUser:
		if f.ScopeID != doer.ID {
			return nil, util.ErrNotExist
		}
		opts.ScopeType, opts.ScopeID = audit_model.ScopeUser, doer.ID
		if f.ActorID != 0 && f.ActorID != doer.ID {
			opts.ActorID = -1 // the own log never widens to another user's actions
		}
	default:
		return nil, util.NewInvalidArgumentErrorf("rule view: view must be one of instance, group, project, user")
	}
	if f.Since != 0 && f.Until != 0 && f.Since > f.Until {
		return nil, util.NewInvalidArgumentErrorf("since must not be after until")
	}
	switch f.Include {
	case "", IncludeAll:
	case IncludeGit:
		cond = cond.And(builder.In("action", gitActions()))
	case IncludeWeb, IncludeNotGit:
		cond = cond.And(builder.NotIn("action", gitActions()))
	default:
		return nil, util.NewInvalidArgumentErrorf("rule include: include must be one of all, web, git, -git")
	}
	if a := f.Action + f.ActionPrefix; a != "" && !inView(f.View, a, f.ActionPrefix != "") {
		return nil, util.NewInvalidArgumentErrorf("rule action_scope: %s is not available in a %s view", a, f.View)
	}
	if ownOnly {
		opts.ActorID = doer.ID
		if f.ActorID != 0 && f.ActorID != doer.ID {
			opts.ActorID = -1
		}
	}
	if f.GroupID != 0 {
		cond = cond.And(subtreeCond(f.GroupID))
	}
	if f.RepoID != 0 {
		cond = cond.And(builder.Eq{"scope_type": audit_model.ScopeRepository, "scope_id": f.RepoID})
	}
	if f.Since != 0 {
		cond = cond.And(builder.Gte{"timestamp_unix": f.Since})
	}
	if f.Until != 0 {
		cond = cond.And(builder.Lte{"timestamp_unix": f.Until})
	}
	if cond.IsValid() {
		opts.SlithubCond = cond
	}
	return opts, nil
}

// windowScope is the registry scope of audit.view_window_days for the view (F2 D8).
func windowScope(ctx context.Context, f *Filter) (registry.Scope, error) {
	switch f.View {
	case ViewGroup:
		return registry.Scope{Kind: registry.ScopeOrg, ID: f.ScopeID, OrgID: f.ScopeID, Groups: grouptree.Ancestors(f.ScopeID)}, nil
	case ViewProject:
		repo, err := repo_model.GetRepositoryByID(ctx, f.ScopeID)
		if err != nil {
			return registry.Scope{}, err
		}
		if err := repo.LoadOwner(ctx); err != nil {
			return registry.Scope{}, err
		}
		s := registry.Scope{Kind: registry.ScopeRepo, ID: repo.ID}
		if repo.Owner.IsOrganization() {
			s.OrgID, s.Groups = repo.OwnerID, grouptree.Ancestors(repo.OwnerID)
		}
		return s, nil
	}
	return registry.Scope{Kind: registry.ScopeInstance}, nil
}

// List lists the view's events newest first by chain seq: a page of limit after the keyset cursor (seq < cursor),
// or with cursor 0 the page-th page by offset. It returns the events, the matching total and the next cursor (0:
// none). Without Since the F2 D8 window applies.
func List(ctx context.Context, doer *user_model.User, f *Filter, cursor int64, page, limit int) ([]*structs.AuditEventV1, int64, int64, error) {
	opts, err := Resolve(ctx, doer, f)
	if err != nil {
		return nil, 0, 0, err
	}
	if f.Since == 0 {
		s, err := windowScope(ctx, f)
		if err != nil {
			return nil, 0, 0, err
		}
		if days := registry.Int(registry.KeyAuditViewWindowDays, s); days > 0 { // 0: no lower bound
			end := time.Now().Unix()
			if f.Until != 0 {
				end = f.Until
			}
			w := builder.Gte{"timestamp_unix": end - days*24*3600}
			if opts.SlithubCond != nil {
				opts.SlithubCond = builder.And(opts.SlithubCond, w)
			} else {
				opts.SlithubCond = w
			}
		}
	}
	limit = max(limit, 1)
	offset := 0
	if cursor == 0 && page > 1 {
		offset = (page - 1) * limit
	}
	events, chain, err := slithub_audit_model.FindChained(ctx, opts, cursor, 0, false, limit+1, offset)
	if err != nil {
		return nil, 0, 0, err
	}
	var next int64
	if len(events) > limit {
		events = events[:limit]
		next = chain[events[limit-1].ID].Seq
	}
	total, err := slithub_audit_model.CountChained(ctx, opts)
	if err != nil {
		return nil, 0, 0, err
	}
	res := make([]*structs.AuditEventV1, len(events))
	for i, e := range events {
		res[i] = slithub_audit.ToV1(e, chain[e.ID])
		slithub_checksource.RenderEvent(ctx, res[i])
	}
	return res, total, next, nil
}

// ListAPI is List for the REST endpoints, counted against ratelimit.audit_api (A-40); a refusal is returned
// unchanged as *slithub_ratelimit.RefusedError.
func ListAPI(ctx context.Context, doer *user_model.User, remoteAddr string, f *Filter, cursor int64, page, limit int) ([]*structs.AuditEventV1, int64, int64, error) {
	if _, err := slithub_ratelimit.Hit("audit_api", slithub_ratelimit.ClientKey(doer, remoteAddr)); err != nil {
		return nil, 0, 0, err
	}
	return List(ctx, doer, f, cursor, page, limit)
}

// scopeRef is the audit scope of an export of the view.
func scopeRef(ctx context.Context, f *Filter) (audit_model.EntityRef, error) {
	switch f.View {
	case ViewGroup, ViewUser:
		return audit.ScopeFromUserID(ctx, f.ScopeID), nil
	case ViewProject:
		repo, err := repo_model.GetRepositoryByID(ctx, f.ScopeID)
		if err != nil {
			return audit_model.EntityRef{}, err
		}
		return audit.ScopeFromRepository(repo), nil
	}
	return audit.ScopeSystem(), nil
}
