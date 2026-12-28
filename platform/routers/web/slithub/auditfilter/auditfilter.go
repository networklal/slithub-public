// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package auditfilter applies the slithub audit view rules to the upstream audit pages (contract S16 hook 2). It is
// kept out of routers/web/slithub because that package imports routers/web/shared/audit.
package auditfilter

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_auditview "gitea.dev/services/slithub/auditview"

	"xorm.io/builder"
)

// dataFilter is the ctx.Data key of the resolved view filter; the export handlers read it.
const dataFilter = "SlithubAuditFilter"

var viewOf = map[audit_model.ScopeType]string{
	"":                            slithub_auditview.ViewInstance,
	audit_model.ScopeOrganization: slithub_auditview.ViewGroup,
	audit_model.ScopeRepository:   slithub_auditview.ViewProject,
	audit_model.ScopeUser:         slithub_auditview.ViewUser,
}

// parseDate reads a web date: YYYY-MM-DD (an until date ends at 23:59:59 UTC) or RFC 3339; false when unparseable.
func parseDate(s string, end bool) (int64, bool) {
	if s == "" {
		return 0, true
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		if end {
			return t.Add(24*time.Hour - time.Second).Unix(), true
		}
		return t.Unix(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix(), true
	}
	return 0, false
}

// Apply resolves the page's view from opts (built by upstream SearchOptionsFromRequest) and the slithub filters
// group, repo, since and until, and replaces opts with the resolved query. It writes 404 or 403 when doer may not
// open the view. An unparseable since or until flashes slithub.audit.bad_date and is ignored (that bound is not
// applied); an action outside the view flashes and matches no rows.
func Apply(ctx *context.Context, opts *audit_model.EventSearchOptions) {
	view := viewOf[opts.ScopeType]
	f := &slithub_auditview.Filter{
		View: view, ScopeID: opts.ScopeID, Action: string(opts.Action), ActionPrefix: string(opts.ActionPrefix),
		Origin: string(opts.Origin), ActorID: opts.ActorID, Include: ctx.FormTrim("include"),
	}
	if g := ctx.FormTrim("group"); g != "" {
		f.GroupID = -1 // an unknown group matches nothing
		if u, err := user_model.GetUserByName(ctx, g); err == nil && u.IsOrganization() {
			f.GroupID = u.ID
		}
	}
	if r := ctx.FormTrim("repo"); r != "" {
		f.RepoID = -1
		if owner, name, ok := cutRepo(r); ok {
			if repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, owner, name); err == nil {
				f.RepoID = repo.ID
			}
		}
	}
	since, okS := parseDate(ctx.FormTrim("since"), false)
	until, okU := parseDate(ctx.FormTrim("until"), true)
	if !okS || !okU {
		ctx.Flash.Error(ctx.Tr("slithub.audit.bad_date"), true)
	}
	if since > 0 && until > 0 && since > until {
		// a To date before the From date applies neither bound; the other filters stay (contract X16c 4.10)
		ctx.Data["SlithubAuditRangeError"] = ctx.Tr("slithub.audit.bad_range")
		since, until = 0, 0
	}
	f.Since, f.Until = since, until

	query := url.Values{}
	for k, v := range ctx.Req.URL.Query() {
		if k != "page" && k != "format" {
			query[k] = v
		}
	}
	ctx.Data["AuditActions"] = slithub_auditview.Filters(view)
	ctx.Data["SlithubAuditView"] = view
	ctx.Data["SlithubAuditGroup"] = ctx.FormTrim("group")
	ctx.Data["SlithubAuditRepo"] = ctx.FormTrim("repo")
	ctx.Data["SlithubAuditSince"] = ctx.FormTrim("since")
	ctx.Data["SlithubAuditUntil"] = ctx.FormTrim("until")
	ctx.Data["SlithubAuditExportURL"] = ctx.Req.URL.Path + "/export"
	if view == slithub_auditview.ViewGroup && ctx.Doer != nil {
		// the group page is open to members (S40 004 #2); the export route stays owner-only, so only owners see links;
		// a member's page shows his own events and says so in its heading (X15-08w, BR-GOV-02-004)
		if owner, err := grouprole.IsOwner(ctx, ctx.Doer, opts.ScopeID); err != nil || !owner {
			ctx.Data["SlithubAuditExportURL"] = ""
			ctx.Data["SlithubAuditOwnOnly"] = true
			ctx.Data["Title"] = ctx.Tr("slithub.audit.own_events_title") // the tab title names the own events (X16c 4.3)
		}
	}
	ctx.Data["SlithubAuditQuery"] = query.Encode()

	res, err := slithub_auditview.Resolve(ctx, ctx.Doer, f)
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case errors.Is(err, util.ErrInvalidArgument):
		if f.Action != "" || f.ActionPrefix != "" {
			ctx.Flash.Error(ctx.Tr("slithub.audit.action_out_of_scope"), true)
		} else {
			ctx.Flash.Error(err.Error(), true)
		}
		ctx.Data[dataFilter+"Error"] = err.Error()
		opts.SlithubCond = builder.Expr("1=0")
	case err != nil:
		ctx.ServerError("auditview.Resolve", err)
	default:
		sort := opts.Sort
		*opts = *res
		opts.Sort = sort
		ctx.Data[dataFilter] = f
	}
}

// Filter returns the view filter Apply resolved for this request; nil and the refusal text when the filter was
// refused.
func Filter(ctx *context.Context) (*slithub_auditview.Filter, string) {
	f, _ := ctx.Data[dataFilter].(*slithub_auditview.Filter)
	msg, _ := ctx.Data[dataFilter+"Error"].(string)
	return f, msg
}

func cutRepo(s string) (owner, name string, ok bool) {
	i := strings.LastIndexByte(s, '/')
	return s[:max(i, 0)], s[i+1:], i > 0 && i+1 < len(s)
}
