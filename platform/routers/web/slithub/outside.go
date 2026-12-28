// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_outside "gitea.dev/services/slithub/outside"

	"xorm.io/builder"
)

// outside collaborator pages (contract S32 sections 4.5 to 4.7, BR-IAM-04-024)

const (
	tplOutsideConvert templates.TplName = "slithub/outside/convert"
	tplOutsideOrg     templates.TplName = "slithub/outside/org"
)

func formUser(ctx *context.Context, name string) *user_model.User {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.NotFound(nil)
		} else {
			ctx.ServerError("GetUserByName", err)
		}
		return nil
	}
	return u
}

// ConvertMember renders the conversion form of a member.
func ConvertMember(ctx *context.Context) {
	u := formUser(ctx, ctx.PathParam("username"))
	if u == nil {
		return
	}
	// shortcut: every repository of the organisation, unpaged; a search box is the upgrade.
	repos := make([]*repo_model.Repository, 0)
	if err := db.GetEngine(ctx).Where(builder.Eq{"owner_id": ctx.Org.Organization.ID}).OrderBy("lower_name").Find(&repos); err != nil {
		ctx.ServerError("repositories", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.outside.convert_title")
	ctx.Data["SlithubMember"] = u
	ctx.Data["SlithubRepos"] = repos
	ctx.HTML(http.StatusOK, tplOutsideConvert)
}

// ConvertMemberPost converts the member to an outside collaborator of the checked repositories.
func ConvertMemberPost(ctx *context.Context) {
	u := formUser(ctx, ctx.PathParam("username"))
	if u == nil {
		return
	}
	if err := slithub_outside.ConvertToOutside(ctx, ctx.Doer, ctx.Org.Organization, u, ctx.Req.Form["repo"], ctx.FormString("permission")); err != nil {
		roleRefusal(ctx, err, ctx.Org.OrgLink+"/members/"+u.Name+"/convert")
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.outside.converted", u.Name))
	ctx.Redirect(ctx.Org.OrgLink + "/members")
}

// OutsideCollaborators renders the organisation page of outside collaborators and former members.
func OutsideCollaborators(ctx *context.Context) {
	org := ctx.Org.Organization
	outs, _, err := slithub_outside.ListOutsideCollaborators(ctx, ctx.Doer, org, db.ListOptions{})
	if err != nil {
		ctx.ServerError("ListOutsideCollaborators", err)
		return
	}
	former, _, err := slithub_outside.ListFormerMembers(ctx, ctx.Doer, org, db.ListOptions{})
	if err != nil {
		ctx.ServerError("ListFormerMembers", err)
		return
	}
	teams, err := org.LoadTeams(ctx)
	if err != nil {
		ctx.ServerError("LoadTeams", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.outside.title")
	ctx.Data["PageIsSlithubOrgOutside"] = true
	ctx.Data["SlithubOutside"] = outs
	ctx.Data["SlithubFormerMembers"] = former
	ctx.Data["SlithubTeams"] = teams
	ctx.HTML(http.StatusOK, tplOutsideOrg)
}

// OutsideCollaboratorsPost converts an outside collaborator to a member of the checked teams.
func OutsideCollaboratorsPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/settings/outside_collaborators"
	u := formUser(ctx, ctx.FormString("user"))
	if u == nil {
		return
	}
	ids := make([]int64, 0)
	for _, v := range ctx.Req.Form["team"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	if err := slithub_outside.ConvertToMember(ctx, ctx.Doer, ctx.Org.Organization, u, ids); err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.outside.converted_member", u.Name))
	ctx.Redirect(back)
}

// ReinstateMemberPost restores a former member.
func ReinstateMemberPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/settings/outside_collaborators"
	u := formUser(ctx, ctx.FormString("user"))
	if u == nil {
		return
	}
	if err := slithub_outside.ReinstateMember(ctx, ctx.Doer, ctx.Org.Organization, u); err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.outside.reinstated", u.Name))
	ctx.Redirect(back)
}

// FormerCollaborators sets the former collaborators of the collaboration page; for a doer who may not reinstate it
// sets nothing and the page shows no section.
func FormerCollaborators(ctx *context.Context) {
	const formerPageSize = 50 // A-50: page width of the former-collaborator section, a display width, no operator setting
	page := max(ctx.FormInt("page"), 1)
	rows, total, err := slithub_outside.ListFormerCollaborators(ctx, ctx.Doer, ctx.Repo.Repository, db.ListOptions{Page: page, PageSize: formerPageSize})
	if err != nil {
		if !errors.Is(err, util.ErrPermissionDenied) {
			ctx.Data["SlithubFormerError"] = true
		}
		return
	}
	ctx.Data["SlithubFormerCollaborators"] = rows
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(formerPageSize).CurPage(page).Build() // X13-23
}

// ReinstateCollaboratorPost restores a former collaborator.
func ReinstateCollaboratorPost(ctx *context.Context) {
	back := ctx.Repo.RepoLink + "/settings/collaboration"
	u := formUser(ctx, ctx.FormString("user"))
	if u == nil {
		return
	}
	if err := slithub_outside.ReinstateCollaborator(ctx, ctx.Doer, ctx.Repo.Repository, u); err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.outside.reinstated", u.Name))
	ctx.Redirect(back)
}
