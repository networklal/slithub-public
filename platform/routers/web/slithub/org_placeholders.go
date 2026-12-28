// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/routers/utils"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

const (
	tplOrgPlaceholders        templates.TplName = "slithub/org/placeholders"
	tplOrgPlaceholderReassign templates.TplName = "slithub/org/placeholder_reassign"
)

// placeholderFailed answers a service error: 404, the text of a refusal, or a server error.
func placeholderFailed(ctx *context.Context, err error) {
	msg, code := util.ErrorUnwrapForUser(err)
	switch {
	case errors.Is(err, util.ErrNotExist), errors.Is(err, util.ErrPermissionDenied):
		ctx.NotFound(nil)
	case msg != "":
		ctx.HTTPError(code, msg)
	default:
		ctx.ServerError("slithub placeholder", err)
	}
}

func orgPlaceholderData(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.placeholder.title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgPlaceholders"] = true
	ctx.Data["SlithubPlaceholderLink"] = ctx.Org.OrgLink + "/settings/placeholders"
}

// OrgPlaceholders lists the placeholders of the organisation; a subgroup without its own shows where they are.
func OrgPlaceholders(ctx *context.Context) {
	orgPlaceholderData(ctx)
	org := ctx.Org.Organization
	manages, err := slithub_placeholder.Manages(ctx, org.ID)
	if err != nil {
		ctx.ServerError("placeholder Manages", err)
		return
	}
	if !manages {
		top, err := user_model.GetUserByID(ctx, slithub_placeholder.TopOrgID(org.ID))
		if err != nil {
			ctx.ServerError("GetUserByID", err)
			return
		}
		ctx.Data["SlithubPlaceholderTop"] = top
		ctx.HTML(http.StatusOK, tplOrgPlaceholders)
		return
	}
	page, pageSize := max(ctx.FormInt("page"), 1), setting.UI.MembersPagingNum
	rows, total, err := slithub_placeholder.List(ctx, ctx.Doer, org, db.ListOptions{Page: page, PageSize: pageSize})
	if err != nil {
		placeholderFailed(ctx, err)
		return
	}
	ctx.Data["SlithubPlaceholders"] = rows
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(pageSize).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplOrgPlaceholders)
}

// OrgPlaceholderReassign shows the form that names the target of one placeholder.
func OrgPlaceholderReassign(ctx *context.Context) {
	orgPlaceholderData(ctx)
	row, err := slithub_placeholder.Get(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParam("id"))
	if err != nil {
		placeholderFailed(ctx, err)
		return
	}
	ctx.Data["SlithubPlaceholder"] = row
	ctx.HTML(http.StatusOK, tplOrgPlaceholderReassign)
}

// OrgPlaceholderReassignPost sends the request.
func OrgPlaceholderReassignPost(ctx *context.Context) {
	link := ctx.Org.OrgLink + "/settings/placeholders"
	r, err := slithub_placeholder.Request(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParam("id"), ctx.FormTrim("target"))
	if err != nil {
		msg, _ := util.ErrorUnwrapForUser(err)
		if msg == "" || errors.Is(err, util.ErrNotExist) || errors.Is(err, util.ErrPermissionDenied) {
			placeholderFailed(ctx, err)
			return
		}
		ctx.Flash.Error(utils.EscapeFlashErrorString(msg)) // the text holds source and typed values
		ctx.Redirect(link + "/" + url.PathEscape(ctx.PathParam("id")) + "/reassign")
		return
	}
	if r.State == "completed" {
		ctx.Flash.Success(ctx.Tr("slithub.placeholder.completed"))
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.placeholder.requested"))
	}
	ctx.Redirect(link)
}

// OrgPlaceholderCancel cancels the pending request of a placeholder.
func OrgPlaceholderCancel(ctx *context.Context) {
	if err := slithub_placeholder.Cancel(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParam("id")); err != nil {
		placeholderFailed(ctx, err)
		return
	}
	ctx.Redirect(ctx.Org.OrgLink + "/settings/placeholders")
}
