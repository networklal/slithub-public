// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	gocontext "context"
	"net/http"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

const tplUserReassignments templates.TplName = "slithub/user/reassignments"

// UserReassignments lists the requests sent to the signed-in user; a GET changes nothing (RM-19).
func UserReassignments(ctx *context.Context) {
	page, pageSize := max(ctx.FormInt("page"), 1), setting.UI.MembersPagingNum
	rows, total, err := slithub_placeholder.Requests(ctx, ctx.Doer, ctx.FormInt64("request"), db.ListOptions{Page: page, PageSize: pageSize})
	if err != nil {
		ctx.ServerError("placeholder Requests", err)
		return
	}
	only := ""
	if action := ctx.FormString("action"); action == "reject" || action == "report" {
		only = action
	}
	ctx.Data["Title"] = ctx.Tr("slithub.reassignment.title")
	ctx.Data["PageIsSettingsSlithubReassignments"] = true
	ctx.Data["SlithubReassignments"] = rows
	ctx.Data["SlithubOnly"] = only
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(pageSize).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplUserReassignments)
}

func userReassignmentAnswer(ctx *context.Context, do func(gocontext.Context, *user_model.User, int64) error, done string) {
	if err := do(ctx, ctx.Doer, ctx.PathParamInt64("id")); err != nil {
		placeholderFailed(ctx, err)
		return
	}
	ctx.Flash.Success(ctx.Tr(done))
	ctx.Redirect(setting.AppSubURL + "/user/settings/reassignments")
}

// UserReassignmentAccept accepts a request; its route requires a recent sign-in.
func UserReassignmentAccept(ctx *context.Context) {
	userReassignmentAnswer(ctx, slithub_placeholder.Accept, "slithub.reassignment.accepted")
}

// UserReassignmentAnswer rejects, reports or revokes: each only reduces what is attributed to the user (D8).
func UserReassignmentAnswer(ctx *context.Context) {
	switch ctx.PathParam("action") {
	case "reject":
		userReassignmentAnswer(ctx, slithub_placeholder.Reject, "slithub.reassignment.rejected")
	case "report":
		userReassignmentAnswer(ctx, slithub_placeholder.Report, "slithub.reassignment.reported")
	case "revoke":
		userReassignmentAnswer(ctx, slithub_placeholder.Revoke, "slithub.reassignment.revoked")
	default:
		ctx.NotFound(nil)
	}
}
