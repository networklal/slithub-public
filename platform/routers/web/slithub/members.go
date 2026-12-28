// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_collab "gitea.dev/services/slithub/collab"
)

const tplGroupMembers templates.TplName = "slithub/group/members"

// GroupSettings sends an owner of the group, direct or through a parent group, to the upstream organisation
// settings; anyone else gets 404 (BR-ORG-02-012 #1).
func GroupSettings(ctx *context.Context) {
	if ctx.ContextUser == nil || !ctx.ContextUser.IsOrganization() || !ctx.Org.IsOwner {
		ctx.NotFound(nil)
		return
	}
	ctx.Redirect(ctx.Org.OrgLink+"/settings", http.StatusSeeOther)
}

func isNotFound(err error) bool { return errors.Is(err, util.ErrNotExist) }

func membersLink(ctx *context.Context) string {
	return ctx.ContextUser.HomeLink() + "/-/members"
}

// GroupMembers lists the memberships of a group with their role and source (BR-ORG-02-012 #2).
func GroupMembers(ctx *context.Context) {
	if ctx.ContextUser == nil || !ctx.ContextUser.IsOrganization() {
		ctx.NotFound(nil)
		return
	}
	org := ctx.Org.Organization
	page := max(ctx.FormInt("page"), 1)
	pageSize := setting.UI.MembersPagingNum
	rows, total, err := slithub_collab.ListGroupMemberships(ctx, ctx.Doer, org, db.ListOptions{Page: page, PageSize: pageSize})
	if err != nil {
		switch {
		case isNotFound(err):
			ctx.NotFound(nil)
		case errors.Is(err, util.ErrPermissionDenied):
			ctx.HTTPError(http.StatusForbidden, err.Error())
		default:
			ctx.ServerError("ListGroupMemberships", err)
		}
		return
	}
	ctx.Data["Title"] = ctx.Locale.TrString("slithub.members.title")
	ctx.Data["SlithubMemberships"] = rows
	ctx.Data["SlithubCanAddMember"] = slithub_collab.CanAddGroupMember(ctx, ctx.Doer, org) == nil
	ctx.Data["SlithubMembersLink"] = membersLink(ctx)
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(pageSize).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplGroupMembers)
}

// GroupMembersPost adds a user to the group as owner or member; a refusal is flashed (BR-ORG-02-012 #3).
func GroupMembersPost(ctx *context.Context) {
	if ctx.ContextUser == nil || !ctx.ContextUser.IsOrganization() {
		ctx.NotFound(nil)
		return
	}
	org, back := ctx.Org.Organization, membersLink(ctx)
	if err := slithub_collab.CanAddGroupMember(ctx, ctx.Doer, org); err != nil {
		if isNotFound(err) {
			ctx.NotFound(nil)
		} else {
			flashOrFail(ctx, err, back)
		}
		return
	}
	name := ctx.FormString("user_name")
	target, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.Flash.Error(ctx.Tr("slithub.group.user_not_exist", name))
			ctx.Redirect(back)
		} else {
			ctx.ServerError("GetUserByName", err)
		}
		return
	}
	role := ctx.FormString("role")
	if _, err := slithub_collab.AddGroupMember(ctx, ctx.Doer, org, target, role); err != nil {
		flashOrFail(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Locale.TrString("slithub.members.added", target.Name, ctx.Locale.TrString("slithub.members.role_"+role)))
	ctx.Redirect(back)
}
