// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_outside "gitea.dev/services/slithub/outside"
	slithub_role "gitea.dev/services/slithub/role"
)

// role assignment pages (contract S32 sections 4.1 to 4.4, BR-IAM-04-016)

const tplRoleAssignments templates.TplName = "slithub/role/assignments"

func assignmentsLink(ctx *context.Context, kind string) string {
	role := ctx.PathParam("role")
	switch kind {
	case slithub_role_model.ScopeOrg:
		return ctx.Org.OrgLink + "/settings/roles/" + role + "/assignments"
	case slithub_role_model.ScopeRepo:
		return ctx.Repo.RepoLink + "/settings/roles/" + role + "/assignments"
	}
	return setting.AppSubURL + "/-/admin/roles/" + ctx.PathParam("id") + "/assignments"
}

func assignmentRef(ctx *context.Context, kind string) (slithub_role.RoleRef, bool) {
	v := ctx.PathParam("role")
	if kind == slithub_role_model.ScopeInstance {
		v = ctx.PathParam("id")
	}
	return slithub_role.ParseRef(v)
}

func assignmentsPage(ctx *context.Context, s slithub_role.Scope) {
	ref, ok := assignmentRef(ctx, s.Kind)
	if !ok {
		ctx.NotFound(nil)
		return
	}
	rows, _, err := slithub_role.ListRoleAssignments(ctx, ctx.Doer, s, ref, db.ListOptions{})
	if err != nil {
		switch {
		case errors.Is(err, util.ErrNotExist), errors.Is(err, util.ErrUnprocessableContent):
			ctx.NotFound(nil)
		case errors.Is(err, util.ErrPermissionDenied):
			ctx.HTTPError(http.StatusForbidden, err.Error())
		default:
			ctx.ServerError("slithub ListRoleAssignments", err)
		}
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.role.assignments_title")
	ctx.Data["SlithubRoleKind"] = s.Kind
	ctx.Data["SlithubAssignLink"] = assignmentsLink(ctx, s.Kind)
	ctx.Data["SlithubRoleRef"] = ref.String()
	ctx.Data["SlithubAssignmentRows"] = rows
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		ctx.Data["PageIsSlithubOrgRoles"] = true
	case slithub_role_model.ScopeRepo:
		ctx.Data["PageIsSlithubRepoRoles"] = true
	}
	if s.Kind != slithub_role_model.ScopeInstance {
		orgID := assignOrgID(s)
		srcs, err := slithub_role.MappableSources(ctx, orgID) // X13-51: instance and own sources only
		if err != nil {
			ctx.ServerError("slithub MappableSources", err)
			return
		}
		ctx.Data["SlithubSources"] = srcs
		if orgID > 0 { // X13-36b, BR-IAM-04-016 #8: the team form
			member := ctx.Doer.IsAdmin // X15-23 (c): teams are listed to organisation members only
			if !member {
				var err error
				if member, err = organization.IsOrganizationMember(ctx, orgID, ctx.Doer.ID); err != nil {
					ctx.ServerError("slithub IsOrganizationMember", err)
					return
				}
			}
			if member {
				teams, err := organization.FindOrgTeams(ctx, orgID)
				if err != nil {
					ctx.ServerError("slithub FindOrgTeams", err)
					return
				}
				ctx.Data["SlithubTeams"] = teams
			}
		}
	}
	ctx.HTML(http.StatusOK, tplRoleAssignments)
}

// assignOrgID is the organisation of the scope: the organisation, the owner organisation of a repository, else 0.
func assignOrgID(s slithub_role.Scope) int64 {
	if s.Kind == slithub_role_model.ScopeOrg {
		return s.ID
	}
	if s.Repo != nil && s.Repo.Owner != nil && s.Repo.Owner.IsOrganization() {
		return s.Repo.OwnerID
	}
	return 0
}

func assignmentsPost(ctx *context.Context, s slithub_role.Scope) {
	back := assignmentsLink(ctx, s.Kind)
	ref, ok := assignmentRef(ctx, s.Kind)
	if !ok {
		ctx.NotFound(nil)
		return
	}
	var err error
	switch ctx.FormString("action") {
	case "group":
		g, gerr := organization.GetOrgByName(ctx, strings.TrimSpace(ctx.FormString("group")))
		if gerr != nil {
			if !organization.IsErrOrgNotExist(gerr) {
				ctx.ServerError("GetOrgByName", gerr)
				return
			}
			err = util.ErrorWrap(util.ErrNotExist, "group: rule exists: group not found")
			break
		}
		err = slithub_role.Assign(ctx, ctx.Doer, s, slithub_role.Principal{Type: slithub_role_model.PrincipalGroup, GroupID: g.ID}, ref)
	case "dirgroup":
		_, err = slithub_role.AssignDirGroup(ctx, ctx.Doer, s, ctx.FormString("source"), ctx.FormString("group"), ref)
	case "team":
		err = slithub_role.Assign(ctx, ctx.Doer, s, slithub_role.Principal{Type: slithub_role_model.PrincipalTeam, TeamID: ctx.FormInt64("team")}, ref)
	default:
		ctx.Status(http.StatusBadRequest)
		return
	}
	if err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.role.assigned"))
	ctx.Redirect(back)
}

func assignmentDelete(ctx *context.Context, s slithub_role.Scope) {
	back := assignmentsLink(ctx, s.Kind)
	var err error
	if c := ctx.FormString("collab"); c != "" && s.Kind != slithub_role_model.ScopeInstance {
		err = deleteCollabRow(ctx, s, c)
	} else {
		ref, ok := assignmentRef(ctx, s.Kind) // X13-26: an assignment of another role is not found
		if !ok {
			ctx.NotFound(nil)
			return
		}
		err = slithub_role.UnassignByID(ctx, ctx.Doer, s, ref, ctx.FormInt64("id"))
	}
	if err != nil {
		roleRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.role.unassigned"))
	ctx.Redirect(back)
}

var errCollabRowMissing = util.ErrorWrap(util.ErrNotExist, "role assignment not found")

// deleteCollabRow removes a listed collaboration row "<repo_id>:<user_id>" of the scope through
// outside.RemoveCollaborator (snapshot first, contract S32 4.2).
func deleteCollabRow(ctx *context.Context, s slithub_role.Scope, v string) error {
	a, b, ok := strings.Cut(v, ":")
	repoID, err1 := strconv.ParseInt(a, 10, 64)
	uid, err2 := strconv.ParseInt(b, 10, 64)
	if !ok || err1 != nil || err2 != nil {
		return errCollabRowMissing
	}
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil || (s.Kind == slithub_role_model.ScopeOrg && repo.OwnerID != s.ID) || (s.Kind == slithub_role_model.ScopeRepo && repo.ID != s.ID) {
		return errCollabRowMissing
	}
	u, err := user_model.GetUserByID(ctx, uid)
	if err != nil {
		return errCollabRowMissing
	}
	return slithub_outside.RemoveCollaborator(ctx, ctx.Doer, repo, u)
}

func orgAssignScope(ctx *context.Context) slithub_role.Scope {
	return slithub_role.OrgScope(ctx.Org.Organization.ID)
}

func repoAssignScope(ctx *context.Context) slithub_role.Scope {
	return slithub_role.RepoScope(ctx.Repo.Repository)
}

// OrgRoleAssignments renders the assignment page of an organisation role.
func OrgRoleAssignments(ctx *context.Context) { assignmentsPage(ctx, orgAssignScope(ctx)) }

// OrgRoleAssignmentsPost assigns the role to an invited group or a directory group.
func OrgRoleAssignmentsPost(ctx *context.Context) { assignmentsPost(ctx, orgAssignScope(ctx)) }

// OrgRoleAssignmentDelete removes one assignment.
func OrgRoleAssignmentDelete(ctx *context.Context) { assignmentDelete(ctx, orgAssignScope(ctx)) }

// RepoRoleAssignments renders the assignment page of a repository role.
func RepoRoleAssignments(ctx *context.Context) { assignmentsPage(ctx, repoAssignScope(ctx)) }

// RepoRoleAssignmentsPost assigns the role to an invited group or a directory group.
func RepoRoleAssignmentsPost(ctx *context.Context) { assignmentsPost(ctx, repoAssignScope(ctx)) }

// RepoRoleAssignmentDelete removes one assignment.
func RepoRoleAssignmentDelete(ctx *context.Context) { assignmentDelete(ctx, repoAssignScope(ctx)) }

// AdminRoleAssignments renders the assignment page of an instance role (list and remove only).
func AdminRoleAssignments(ctx *context.Context) { assignmentsPage(ctx, slithub_role.InstanceScope()) }

// AdminRoleAssignmentDelete removes one assignment of an instance role.
func AdminRoleAssignmentDelete(ctx *context.Context) {
	assignmentDelete(ctx, slithub_role.InstanceScope())
}
