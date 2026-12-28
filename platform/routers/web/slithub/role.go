// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	gocontext "context"
	"net/http"
	"strconv"
	"strings"

	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	repo_service "gitea.dev/services/repository"
	slithub_outside "gitea.dev/services/slithub/outside"
	slithub_role "gitea.dev/services/slithub/role"
)

// role pages (contract S29 section 4, BR-IAM-04-001, BR-IAM-04-013)

const tplRoles templates.TplName = "slithub/role/roles"

// RoleChoice is one role offered by a dropdown or a select.
type RoleChoice struct {
	Value     string // the posted value
	LocaleKey string // slithub.role.<key> for a predefined role
	Name      string // the name of a custom role
}

// upstreamModeValues are the dropdown values of the roles the upstream collaboration modes express.
var upstreamModeValues = map[string]string{slithub_role_model.KeyReporter: "1", slithub_role_model.KeyDeveloper: "2", slithub_role_model.KeyOwner: "3"}

// projectRoleLabel is the locale key of a role on the project pages (collaboration and invitations, X13-52, D-117):
// the project-level owner row is the repository administrator role, named Admin there; the organisation owner role
// is assigned at group level only (BR-ORG-02-013 #2).
func projectRoleLabel(key string) string {
	if key == slithub_role_model.KeyOwner {
		return "slithub.role.admin"
	}
	return "slithub.role." + key
}

func roleChoices(ctx *context.Context, s slithub_role.Scope, upstreamValues bool) []*RoleChoice {
	out := make([]*RoleChoice, 0)
	for _, r := range slithub_role_model.Matrix() {
		v := r.Key
		if mv, ok := upstreamModeValues[r.Key]; ok && upstreamValues {
			v = mv
		}
		lk := "slithub.role." + r.Key
		if upstreamValues {
			lk = projectRoleLabel(r.Key)
		}
		out = append(out, &RoleChoice{Value: v, LocaleKey: lk})
	}
	customs, err := slithub_role.VisibleRoles(ctx, s)
	if err != nil {
		log.Error("slithub role: listing roles failed: %v", err)
	}
	for _, c := range customs {
		out = append(out, &RoleChoice{Value: "role:" + strconv.FormatInt(c.ID, 10), Name: c.Name})
	}
	return out
}

func choiceLabel(ctx *context.Context, choices []*RoleChoice, value string) string {
	for _, c := range choices {
		if c.Value == value {
			if c.LocaleKey != "" {
				return ctx.Locale.TrString(c.LocaleKey)
			}
			return c.Name
		}
	}
	return value
}

// CollaborationRoles sets the role menu and the role label of every collaborator and role-only assignee of the
// collaboration page (001 #1).
func CollaborationRoles(ctx *context.Context) {
	repo := ctx.Repo.Repository
	choices := roleChoices(ctx, slithub_role.RepoScope(repo), true)
	rows, err := slithub_role.CollaboratorRoles(ctx, repo)
	if err != nil {
		ctx.ServerError("slithub CollaboratorRoles", err)
		return
	}
	labels := map[int64]string{}
	if collabs, ok := ctx.Data["Collaborators"].([]*repo_model.Collaborator); ok {
		for _, c := range collabs {
			v := strconv.Itoa(int(c.Collaboration.Mode))
			if r, ok := rows[c.ID]; ok {
				v = r
			}
			labels[c.ID] = choiceLabel(ctx, choices, v)
		}
	}
	only, err := slithub_role.RoleOnlyUsers(ctx, repo)
	if err != nil {
		ctx.ServerError("slithub RoleOnlyUsers", err)
		return
	}
	for _, o := range only {
		labels[o.User.ID] = choiceLabel(ctx, choices, o.Role)
	}
	ctx.Data["SlithubRoleMenu"] = choices
	ctx.Data["SlithubCollabRoles"] = labels
	ctx.Data["SlithubRoleOnly"] = only
}

func roleRefusal(ctx *context.Context, err error, back string) {
	if msg, _ := util.ErrorUnwrapForUser(err); msg != "" {
		ctx.Flash.Error(msg)
		ctx.Redirect(back)
		return
	}
	ctx.ServerError("slithub role", err)
}

// CollaboratorRolePost runs before the upstream access-mode change: a numeric mode clears the role row and passes
// on; a role key or role:<id> is stored here.
func CollaboratorRolePost(ctx *context.Context) {
	u, err := user_model.GetUserByID(ctx, ctx.FormInt64("uid"))
	if err != nil {
		ctx.Status(http.StatusBadRequest)
		return
	}
	mode := ctx.FormString("mode")
	if n, err := strconv.Atoi(mode); err == nil && perm.AccessMode(n) >= perm.AccessModeRead && perm.AccessMode(n) <= perm.AccessModeAdmin {
		upstream := func(c gocontext.Context) error {
			return repo_service.AddOrUpdateCollaborator(c, ctx.Repo.Repository, u, perm.AccessMode(n))
		}
		if _, removed, err := slithub_role.ClearCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, upstream); err != nil {
			log.Error("AddOrUpdateCollaborator: %v", err)
			ctx.Status(http.StatusBadRequest)
		} else if removed {
			ctx.JSONOK()
		}
		return
	}
	ref, ok := slithub_role.ParseRef(mode)
	if !ok {
		ctx.Status(http.StatusBadRequest)
		return
	}
	if err := slithub_role.SetCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, ref.Key, ref.ID); err != nil {
		if msg, _ := util.ErrorUnwrapForUser(err); msg != "" {
			ctx.JSONError(msg)
			return
		}
		ctx.ServerError("slithub SetCollaboratorRole", err)
		return
	}
	ctx.JSONOK()
}

// CollaboratorRoleDelete runs before the upstream collaborator removal: it removes the role row and answers itself
// for a role-only assignee.
func CollaboratorRoleDelete(ctx *context.Context) {
	u, err := user_model.GetUserByID(ctx, ctx.FormInt64("id"))
	if err != nil {
		return // upstream answers
	}
	if err := slithub_outside.SnapshotCollaborator(ctx, ctx.Repo.Repository, u); err != nil { // contract S32 4.7
		ctx.ServerError("slithub SnapshotCollaborator", err)
		return
	}
	upstream := func(c gocontext.Context) error { return repo_service.DeleteCollaboration(c, ctx.Repo.Repository, u) }
	isCollab, removed, err := slithub_role.ClearCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, upstream)
	if err != nil {
		if msg, _ := util.ErrorUnwrapForUser(err); msg != "" {
			ctx.Flash.Error(msg)
			ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/collaboration")
			return
		}
		log.Error("slithub CollaboratorRoleDelete: %v", err) // X13-27: no internal error text in the flash
		ctx.Flash.Error(ctx.Tr("error.occurred"))
		ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/collaboration")
		return
	}
	if removed {
		if isCollab {
			ctx.Flash.Success(ctx.Tr("repo.settings.remove_collaborator_success"))
		} else {
			ctx.Flash.Success(ctx.Tr("slithub.role.unassigned"))
		}
		ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/collaboration")
	}
}

func rolesPage(ctx *context.Context, s slithub_role.Scope, kind, link string) {
	ctx.Data["Title"] = ctx.Tr("slithub.role.title")
	ctx.Data["SlithubRoleKind"] = kind
	ctx.Data["SlithubRoleLink"] = link
	ctx.Data["SlithubRoleMatrix"] = slithub_role_model.Matrix()
	ctx.Data["SlithubRoleMatrixUnits"] = []string{"code", "issues", "pulls", "releases", "wiki", "projects", "packages", "actions"}
	rows := make([][]string, 0)
	for _, r := range slithub_role_model.Matrix() {
		row := make([]string, 0, len(slithub_role_model.MatrixUnits))
		for _, t := range slithub_role_model.MatrixUnits {
			row = append(row, r.UnitMode(t).ToString())
		}
		rows = append(rows, row)
	}
	ctx.Data["SlithubRoleMatrixModes"] = rows
	own, err := slithub_role.OwnRoles(ctx, s)
	if err != nil {
		ctx.ServerError("slithub OwnRoles", err)
		return
	}
	ctx.Data["SlithubOwnRoles"] = own
	ctx.Data["SlithubCanManageRoles"] = slithub_role.CanManage(ctx, ctx.Doer, s)
	ctx.Data["SlithubRolePermissions"] = slithub_role_model.Permissions
	ctx.Data["SlithubRoleChoices"] = roleChoices(ctx, s, false)
	if kind == slithub_role_model.ScopeOrg {
		as, err := slithub_role.Assignments(ctx, s)
		if err != nil {
			ctx.ServerError("slithub Assignments", err)
			return
		}
		type userRow struct {
			User *user_model.User
			Role string
			Ref  string
		}
		users := make([]*userRow, 0)
		for _, a := range as {
			if a.PrincipalType != slithub_role_model.PrincipalUser {
				continue
			}
			if u, err := user_model.GetUserByID(ctx, a.PrincipalID); err == nil {
				ref := a.RoleKey
				if a.RoleID > 0 {
					ref = strconv.FormatInt(a.RoleID, 10)
				}
				users = append(users, &userRow{User: u, Role: slithub_role.RoleLabel(ctx, a), Ref: ref})
			}
		}
		ctx.Data["SlithubRoleAssignments"] = users
	}
	ctx.HTML(http.StatusOK, tplRoles)
}

func rolesPost(ctx *context.Context, s slithub_role.Scope, back string) {
	var err error
	msg := ""
	switch ctx.FormString("action") {
	case "create":
		_, err = slithub_role.CreateRole(ctx, ctx.Doer, s, slithub_role.CreateOptions{
			Name: ctx.FormString("name"), BaseRole: ctx.FormString("base_role"), Permissions: ctx.Req.Form["permissions"],
		})
		msg = "slithub.role.created"
	case "delete":
		err = slithub_role.DeleteRole(ctx, ctx.Doer, s, ctx.FormInt64("id"))
		msg = "slithub.role.deleted"
	case "assign", "unassign":
		ref, ok := slithub_role.ParseRef(ctx.FormString("role"))
		if !ok {
			err = slithub_role_model.ErrRoleNotExist
			break
		}
		p := slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: strings.TrimSpace(ctx.FormString("user"))}
		if ctx.FormString("action") == "assign" {
			err, msg = slithub_role.Assign(ctx, ctx.Doer, s, p, ref), "slithub.role.assigned"
		} else {
			err, msg = slithub_role.Unassign(ctx, ctx.Doer, s, p, ref), "slithub.role.unassigned"
		}
	default:
		ctx.Status(http.StatusBadRequest)
		return
	}
	if err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr(msg))
	ctx.Redirect(back)
}

// OrgRoles renders the organisation role page.
func OrgRoles(ctx *context.Context) {
	ctx.Data["PageIsSlithubOrgRoles"] = true
	rolesPage(ctx, slithub_role.OrgScope(ctx.Org.Organization.ID), slithub_role_model.ScopeOrg, ctx.Org.OrgLink+"/settings/roles")
}

// OrgRolesPost creates or deletes an organisation role, or assigns or removes a user role on the organisation.
func OrgRolesPost(ctx *context.Context) {
	rolesPost(ctx, slithub_role.OrgScope(ctx.Org.Organization.ID), ctx.Org.OrgLink+"/settings/roles")
}

// RepoRoles renders the repository role page.
func RepoRoles(ctx *context.Context) {
	ctx.Data["PageIsSettingsSlithubRoles"] = true
	rolesPage(ctx, slithub_role.RepoScope(ctx.Repo.Repository), slithub_role_model.ScopeRepo, ctx.Repo.RepoLink+"/settings/roles")
}

// RepoRolesPost creates or deletes a repository role.
func RepoRolesPost(ctx *context.Context) {
	rolesPost(ctx, slithub_role.RepoScope(ctx.Repo.Repository), ctx.Repo.RepoLink+"/settings/roles")
}

// AdminRoles renders the instance role page.
func AdminRoles(ctx *context.Context) {
	ctx.Data["PageIsAdminSlithubRoles"] = true
	rolesPage(ctx, slithub_role.InstanceScope(), slithub_role_model.ScopeInstance, setting.AppSubURL+"/-/admin/roles")
}

// AdminRolesPost creates or deletes an instance role.
func AdminRolesPost(ctx *context.Context) {
	rolesPost(ctx, slithub_role.InstanceScope(), setting.AppSubURL+"/-/admin/roles")
}

// TeamRoles sets the role assignments of the team page and the choices of its owner form.
func TeamRoles(ctx *context.Context) {
	as, err := slithub_role.TeamAssignments(ctx, ctx.Org.Team)
	if err != nil {
		ctx.ServerError("slithub TeamAssignments", err)
		return
	}
	ctx.Data["SlithubTeamRoles"] = as
	ctx.Data["SlithubTeamRoleChoices"] = roleChoices(ctx, slithub_role.OrgScope(ctx.Org.Organization.ID), false)
}

// TeamRolesPost assigns or removes a role of the team on the organisation or on one of its repositories.
func TeamRolesPost(ctx *context.Context) {
	back := teamLink(ctx)
	s := slithub_role.OrgScope(ctx.Org.Organization.ID)
	if name := strings.TrimSpace(ctx.FormString("repo")); name != "" {
		repo, err := repo_model.GetRepositoryByName(ctx, ctx.Org.Organization.ID, name)
		if err != nil {
			roleRefusal(ctx, util.ErrorWrap(util.ErrNotExist, "repository not found"), back)
			return
		}
		s = slithub_role.RepoScope(repo)
	}
	ref, ok := slithub_role.ParseRef(ctx.FormString("role"))
	if !ok {
		roleRefusal(ctx, slithub_role_model.ErrRoleNotExist, back)
		return
	}
	p := slithub_role.Principal{Type: slithub_role_model.PrincipalTeam, TeamID: ctx.Org.Team.ID}
	var err error
	msg := "slithub.role.assigned"
	if ctx.FormString("action") == "unassign" {
		err, msg = slithub_role.Unassign(ctx, ctx.Doer, s, p, ref), "slithub.role.unassigned"
	} else {
		err = slithub_role.Assign(ctx, ctx.Doer, s, p, ref)
	}
	if err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr(msg))
	ctx.Redirect(back)
}
