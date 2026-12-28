// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/htmlutil"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_collab "gitea.dev/services/slithub/collab"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplTeamParentConfirm templates.TplName = "slithub/collab/team_parent_confirm"

// collabRefusal is the user-facing text of a collab error: the rule message, or false for an internal error.
func collabRefusal(err error) (string, bool) {
	var re *slithub_collab.RuleError
	if errors.As(err, &re) {
		return re.Msg, true
	}
	if errors.Is(err, util.ErrNotExist) || errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrUnprocessableContent) {
		return err.Error(), true
	}
	return "", false
}

// flashOrFail flashes a refusal and redirects to back; an internal error answers 500.
func flashOrFail(ctx *context.Context, err error, back string) {
	if msg, ok := collabRefusal(err); ok {
		ctx.Flash.Error(msg)
		ctx.Redirect(back)
		return
	}
	ctx.ServerError("slithub collab", err)
}

func teamLink(ctx *context.Context) string {
	return ctx.Org.OrgLink + "/teams/" + url.PathEscape(ctx.Org.Team.LowerName)
}

func formUsers(ctx *context.Context) ([]*user_model.User, error) {
	_ = ctx.Req.ParseForm()
	var ids []int64
	for _, v := range ctx.Req.Form["uid"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return user_model.GetUsersByIDs(ctx, ids)
}

// MaintainerMayAct reports whether the doer maintains ctx.Org.Team; for "add" the named user must be an
// organisation member (BR-IAM-04-027).
func MaintainerMayAct(ctx *context.Context) bool {
	t := ctx.Org.Team
	if ctx.Doer == nil || t == nil || t.IsOwnerTeam() {
		return false
	}
	ok, err := slithub_team_model.IsMaintainer(ctx, t.ID, ctx.Doer.ID)
	if err != nil || !ok {
		return false
	}
	if ctx.PathParam("action") == "add" {
		u, err := user_model.GetUserByName(ctx, strings.ToLower(ctx.FormString("uname")))
		if err != nil {
			return false
		}
		member, err := organization.IsOrganizationMember(ctx, t.OrgID, u.ID)
		return err == nil && member
	}
	return true
}

// RefuseOwnerSelfChange answers a JSON error when an owner removes their own owner role (BR-IAM-04-006).
func RefuseOwnerSelfChange(ctx *context.Context, team *organization.Team, target *user_model.User) bool {
	err := slithub_collab.CheckOwnerSelfChange(ctx, ctx.Doer, ctx.Org.Organization.ID, team, target)
	if err == nil {
		return false
	}
	var re *slithub_collab.RuleError
	if errors.As(err, &re) && re.Rule == "owner_self_role" {
		// a toast would vanish with the link; a flash stays after the redirect (X16g RX-11)
		owners := ctx.Org.OrgLink + "/teams/owners"
		ctx.Flash.Error(htmlutil.HTMLFormat(`%s <a href="%s">%s</a>`, ctx.Locale.TrString("slithub.org.owner_self_role"), owners, ctx.Locale.TrString("slithub.org.owner_self_role_link")))
		back := ctx.Org.OrgLink + "/members"
		if team != nil {
			back = ctx.Org.OrgLink + "/teams/" + url.PathEscape(team.LowerName)
		}
		ctx.JSONRedirect(back)
	} else if msg, ok := collabRefusal(err); ok {
		ctx.JSONError(msg)
	} else {
		ctx.ServerError("slithub owner self change", err)
	}
	return true
}

// TeamMembersData sets the maintainer data of the team page (BR-IAM-04-027).
func TeamMembersData(ctx *context.Context) {
	t := ctx.Org.Team
	ids, err := slithub_team_model.MaintainerIDs(ctx, t.ID)
	if err != nil {
		ctx.ServerError("slithub maintainers", err)
		return
	}
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	canAdmin, _ := slithub_collab.IsTeamAdmin(ctx, ctx.Doer, t)
	ctx.Data["SlithubMaintainers"] = m
	ctx.Data["SlithubIsTeamMaintainer"] = ctx.Doer != nil && m[ctx.Doer.ID] && !t.IsOwnerTeam()
	ctx.Data["SlithubCanAdminTeam"] = canAdmin && !t.IsOwnerTeam()
}

// TeamMaintainersPost promotes or demotes the ticked members (BR-IAM-04-027).
func TeamMaintainersPost(ctx *context.Context) {
	users, err := formUsers(ctx)
	if err != nil {
		ctx.ServerError("slithub maintainers users", err)
		return
	}
	if err := slithub_collab.SetMaintainers(ctx, ctx.Doer, ctx.Org.Team, users, ctx.FormString("action") != "demote"); err != nil {
		flashOrFail(ctx, err, teamLink(ctx))
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.collab.maintainers_updated"))
	ctx.Redirect(teamLink(ctx))
}

// TeamEditData sets the parent choices of the team edit page (BR-IAM-04-028).
func TeamEditData(ctx *context.Context) {
	t := ctx.Org.Team
	teams, err := organization.FindOrgTeams(ctx, t.OrgID)
	if err != nil {
		ctx.ServerError("slithub teams", err)
		return
	}
	parents, err := slithub_team_model.OrgParents(ctx, t.OrgID)
	if err != nil {
		ctx.ServerError("slithub parents", err)
		return
	}
	choices := make([]*organization.Team, 0, len(teams))
	for _, x := range teams {
		if x.ID != t.ID && !x.IsOwnerTeam() {
			choices = append(choices, x)
		}
	}
	ctx.Data["SlithubParentTeams"] = choices
	ctx.Data["SlithubParentID"] = parents[t.ID]
}

func submittedParent(ctx *context.Context) (parentID int64, changed bool) {
	v := ctx.FormString("slithub_parent_id")
	if v == "" || ctx.Org.Team.IsOwnerTeam() {
		return 0, false
	}
	parentID, _ = strconv.ParseInt(v, 10, 64)
	parents, err := slithub_team_model.OrgParents(ctx, ctx.Org.Team.OrgID)
	if err != nil {
		return 0, false
	}
	return parentID, parents[ctx.Org.Team.ID] != parentID
}

// RefuseTeamParent checks a changed parent of the edit form; an invalid one flashes the rule and redirects to
// the edit page, applying nothing (028 #2).
func RefuseTeamParent(ctx *context.Context) bool {
	parentID, changed := submittedParent(ctx)
	if !changed {
		return false
	}
	if _, err := slithub_collab.PreviewParent(ctx, ctx.Doer, ctx.Org.Team, parentID); err != nil {
		flashOrFail(ctx, err, teamLink(ctx)+"/edit")
		return true
	}
	return false
}

// RedirectAfterTeamEdit goes to the access change page when the parent changed, else to the team page (028 #3).
func RedirectAfterTeamEdit(ctx *context.Context, t *organization.Team) {
	link := ctx.Org.OrgLink + "/teams/" + url.PathEscape(t.LowerName)
	if parentID, changed := submittedParent(ctx); changed {
		ctx.Redirect(link + "/parent?parent_id=" + strconv.FormatInt(parentID, 10))
		return
	}
	ctx.Redirect(link)
}

// TeamParent shows the access change of a parent change before it is applied (028 #3).
func TeamParent(ctx *context.Context) {
	parentID := ctx.FormInt64("parent_id")
	change, err := slithub_collab.PreviewParent(ctx, ctx.Doer, ctx.Org.Team, parentID)
	if err != nil {
		flashOrFail(ctx, err, teamLink(ctx)+"/edit")
		return
	}
	parentName := ""
	if parentID != 0 {
		if p, err := organization.GetTeamByID(ctx, parentID); err == nil {
			parentName = p.Name
		}
	}
	ctx.Data["Title"] = ctx.Tr("slithub.collab.access_change")
	ctx.Data["Team"] = ctx.Org.Team
	ctx.Data["SlithubParentID"] = parentID
	ctx.Data["SlithubParentName"] = parentName
	ctx.Data["SlithubChange"] = change
	ctx.Data["SlithubAllRepos"] = slithub_collab.AllRepos
	ctx.Data["SlithubTeamLink"] = teamLink(ctx)
	ctx.HTML(http.StatusOK, tplTeamParentConfirm)
}

// TeamParentPost applies the confirmed parent change.
func TeamParentPost(ctx *context.Context) {
	if _, err := slithub_collab.SetParent(ctx, ctx.Doer, ctx.Org.Team, ctx.FormInt64("parent_id")); err != nil {
		flashOrFail(ctx, err, teamLink(ctx)+"/edit")
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.collab.parent_updated"))
	ctx.Redirect(teamLink(ctx))
}

// PromoteOwnersPost promotes the ticked members to owner (006 #2).
func PromoteOwnersPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/members"
	users, err := formUsers(ctx)
	if err != nil {
		ctx.ServerError("slithub owners users", err)
		return
	}
	if err := slithub_collab.PromoteOwners(ctx, ctx.Doer, ctx.Org.Organization, users); err != nil {
		flashOrFail(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.collab.owners_promoted"))
	ctx.Redirect(back)
}

// CollabSettingsData sets the base permission, team creation and all-repository roles of the settings page (005).
func CollabSettingsData(ctx *context.Context) {
	org := ctx.Org.Organization
	s := slithub_setting.ScopeOfOrg(org.AsUser())
	ctx.Data["SlithubBasePermission"] = registry.String(registry.KeyOrgBasePermission, s)
	ctx.Data["SlithubTeamsCreation"] = registry.String(registry.KeyTeamsCreation, s)
	roles, _, err := slithub_collab.ListAllRepoRoles(ctx, ctx.Doer, org, db.ListOptions{Page: 1, PageSize: setting.UI.MembersPagingNum})
	if err != nil {
		roles = nil
	}
	ctx.Data["SlithubAllRepoRoles"] = roles
}

// SaveCollabSettings stores a changed base_permission or teams_creation at org scope; on error it flashes,
// redirects and returns true, on success it returns false so upstream saves and flashes.
func SaveCollabSettings(ctx *context.Context) bool {
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	for _, f := range []struct{ field, key string }{
		{"base_permission", registry.KeyOrgBasePermission},
		{"teams_creation", registry.KeyTeamsCreation},
	} {
		v := ctx.FormString(f.field)
		if v == "" || registry.String(f.key, s) == v {
			continue
		}
		if _, err := slithub_setting.Set(ctx, ctx.Doer, s, f.key, v); err != nil {
			if !errors.Is(err, util.ErrAlreadyExist) && !errors.Is(err, util.ErrPermissionDenied) &&
				!errors.Is(err, util.ErrUnprocessableContent) && !errors.Is(err, util.ErrNotExist) &&
				!errors.Is(err, util.ErrInvalidArgument) {
				ctx.ServerError("SaveCollabSettings", err)
				return true
			}
			ctx.Flash.Error(err.Error())
			ctx.Redirect(ctx.Org.OrgLink + "/settings")
			return true
		}
	}
	return false
}

// AllRepoRolesPost sets or removes a user's all-repository role (005).
func AllRepoRolesPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/settings"
	u, err := user_model.GetUserByName(ctx, ctx.FormString("user_name"))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.Flash.Error(ctx.Tr("form.user_not_exist"))
			ctx.Redirect(back)
		} else {
			ctx.ServerError("GetUserByName", err)
		}
		return
	}
	if ctx.FormString("action") == "remove" {
		err = slithub_collab.RemoveAllRepoRole(ctx, ctx.Doer, ctx.Org.Organization, u)
	} else {
		_, err = slithub_collab.SetAllRepoRole(ctx, ctx.Doer, ctx.Org.Organization, u, ctx.FormString("permission"))
	}
	if err != nil {
		flashOrFail(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("org.settings.update_setting_success"))
	ctx.Redirect(back)
}

// AccessListData sets the access list of the repository Collaboration page (008 #3).
func AccessListData(ctx *context.Context) {
	page := max(ctx.FormInt("access_page"), 1)
	entries, total, err := slithub_collab.AccessList(ctx, ctx.Doer, ctx.Repo.Repository, db.ListOptions{Page: page, PageSize: setting.UI.MembersPagingNum})
	if err != nil {
		if _, ok := collabRefusal(err); ok {
			return
		}
		ctx.ServerError("slithub access list", err)
		return
	}
	ctx.Data["SlithubAccessList"] = entries
	ctx.Data["SlithubAccessTotal"] = total
}
