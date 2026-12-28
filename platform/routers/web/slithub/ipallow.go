// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"

	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/context"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"
)

const (
	tplOrgIPAllow   templates.TplName = "slithub/org/ipallow"
	tplAdminIPAllow templates.TplName = "slithub/admin/ipallow"
)

// IPAllowRow is one row of the allow-list table (contract S47 4.6).
type IPAllowRow struct {
	ID          int64
	CIDR        string
	Description string
	AddedBy     string
	CreatedUnix timeutil.TimeStamp
}

// ipAllowTarget is the list a page manages: the organisation of the request, or the instance (owner 0).
func ipAllowTarget(ctx *context.Context) (ownerID int64, link string, tpl templates.TplName) {
	if ctx.Org != nil && ctx.Org.Organization != nil {
		return ctx.Org.Organization.ID, ctx.Org.OrgLink + "/settings/ip_allowlist", tplOrgIPAllow
	}
	return 0, setting.AppSubURL + "/-/admin/ip_allowlist", tplAdminIPAllow
}

// ipAllowRender fills and renders the list page; result is the line of the check tool ("" for none).
func ipAllowRender(ctx *context.Context, result string) {
	ownerID, link, tpl := ipAllowTarget(ctx)
	entries, err := slithub_ipallow.List(ctx, ctx.Doer, ownerID)
	if err != nil {
		ipAllowError(ctx, err, "")
		return
	}
	rows, err := ipAllowRows(ctx, entries)
	if err != nil {
		ctx.ServerError("ipallow users", err)
		return
	}
	addr := slithub_ipallow.AddrFrom(ctx)
	if ownerID == 0 {
		ctx.Data["Title"] = ctx.Tr("slithub.ipallow.instance_title")
		ctx.Data["PageIsAdminSlithubIPAllow"] = true
	} else {
		ctx.Data["Title"] = ctx.Tr("slithub.ipallow.title")
		ctx.Data["PageIsOrgSettings"] = true
		ctx.Data["PageIsSlithubOrgIPAllow"] = true
		inForce, err := slithub_ipallow.InForce(ctx, ownerID)
		if err != nil {
			ctx.ServerError("ipallow InForce", err)
			return
		}
		if inForce && addr != "" {
			ok, err := slithub_ipallow.Check(ctx, ctx.Doer, ownerID, addr)
			ctx.Data["SlithubIPAllowSelfOutside"] = err == nil && !ok
		} else {
			ctx.Data["SlithubIPAllowSelfOutside"] = inForce
		}
	}
	ctx.Data["SlithubIPAllowLink"] = link
	ctx.Data["SlithubIPAllowRows"] = rows
	ctx.Data["SlithubIPAllowYourAddress"] = addr
	ctx.Data["SlithubIPAllowResult"] = result
	ctx.HTML(http.StatusOK, tpl)
}

func ipAllowRows(ctx *context.Context, entries []*slithub_ipallow_model.Entry) ([]IPAllowRow, error) {
	ids := make([]int64, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.CreatedBy)
	}
	users, err := user_model.GetUsersMapByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	rows := make([]IPAllowRow, 0, len(entries))
	for _, e := range entries {
		by := user_model.NewGhostUser().Name // the account was deleted (section 3)
		if u, ok := users[e.CreatedBy]; ok {
			by = u.Name
		}
		rows = append(rows, IPAllowRow{ID: e.ID, CIDR: e.CIDR, Description: e.Description, AddedBy: by, CreatedUnix: e.CreatedUnix})
	}
	return rows, nil
}

// ipAllowError answers a service refusal: a flash with the rule text and a redirect for a rule, 404 for a missing
// permission or range, an error page otherwise.
func ipAllowError(ctx *context.Context, err error, back string) {
	e, ok := slithub_ipallow.AsError(err)
	switch {
	case ok && e.Rule != "" && back != "":
		args := e.Args
		if e.Rule == slithub_ipallow.RuleDescription {
			args = nil // the locale text names the width itself
		}
		ctx.Flash.Error(ctx.Tr("slithub.ipallow.err_"+strings.TrimPrefix(e.Rule, "ip_allow_"), args...))
		ctx.Redirect(back)
	case ok && (e == slithub_ipallow.ErrPermission || e == slithub_ipallow.ErrNotExist):
		ctx.NotFound(err)
	default:
		ctx.ServerError("ipallow", err)
	}
}

// ipAllowAdd handles the add form of the organisation and instance pages (4.7, 4.8).
func ipAllowAdd(ctx *context.Context) {
	ownerID, link, _ := ipAllowTarget(ctx)
	e, err := slithub_ipallow.Add(ctx, ctx.Doer, ownerID, ctx.FormString("cidr"), ctx.FormString("description"))
	if err != nil {
		ipAllowError(ctx, err, link)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.ipallow.range_added", e.CIDR))
	ctx.Redirect(link)
}

func ipAllowDelete(ctx *context.Context) {
	ownerID, link, _ := ipAllowTarget(ctx)
	e, err := slithub_ipallow.Remove(ctx, ctx.Doer, ownerID, ctx.FormInt64("id"))
	if err != nil {
		ipAllowError(ctx, err, link)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.ipallow.range_removed", e.CIDR))
	ctx.Redirect(link)
}

// ipAllowCheck re-renders the page with the answer of the check tool in its result element (4.6).
func ipAllowCheck(ctx *context.Context) {
	ownerID, _, _ := ipAllowTarget(ctx)
	address := strings.TrimSpace(ctx.FormString("address"))
	ok, err := slithub_ipallow.Check(ctx, ctx.Doer, ownerID, address)
	var result string
	switch e, isRule := slithub_ipallow.AsError(err); {
	case err == nil && ok:
		result = ctx.Locale.TrString("slithub.ipallow.result_allowed", address)
	case err == nil:
		result = ctx.Locale.TrString("slithub.ipallow.result_not_allowed", address)
	case isRule && e.Rule == slithub_ipallow.RuleInvalid:
		result = ctx.Locale.TrString("slithub.ipallow.check_invalid", address)
	default:
		ipAllowError(ctx, err, "")
		return
	}
	ipAllowRender(ctx, result)
}

// OrgIPAllow shows /org/{org}/settings/ip_allowlist (BR-ORG-04-018).
func OrgIPAllow(ctx *context.Context) { ipAllowRender(ctx, "") }

// OrgIPAllowPost adds a range to the organisation list.
func OrgIPAllowPost(ctx *context.Context) { ipAllowAdd(ctx) }

// OrgIPAllowCheck answers the check tool of the organisation page.
func OrgIPAllowCheck(ctx *context.Context) { ipAllowCheck(ctx) }

// OrgIPAllowDelete removes a range from the organisation list.
func OrgIPAllowDelete(ctx *context.Context) { ipAllowDelete(ctx) }

// AdminIPAllow shows /-/admin/ip_allowlist, the instance list (4.9).
func AdminIPAllow(ctx *context.Context) { ipAllowRender(ctx, "") }

// AdminIPAllowPost adds a range to the instance list.
func AdminIPAllowPost(ctx *context.Context) { ipAllowAdd(ctx) }

// AdminIPAllowCheck answers the check tool of the instance page.
func AdminIPAllowCheck(ctx *context.Context) { ipAllowCheck(ctx) }

// AdminIPAllowDelete removes a range from the instance list.
func AdminIPAllowDelete(ctx *context.Context) { ipAllowDelete(ctx) }
