// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package teamrows removes the S14 side rows of a deleted team, a member leaving a team and a user leaving an
// organisation, and records each removal in the caller's transaction (X8-21, A-81). services/org calls it from
// its tagged hooks, so it never imports services/org or services/slithub/collab.
package teamrows

import (
	"context"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/organization"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionTeamMaintainerRemove = audit_model.Define("team_maintainer_remove", "Removed a team maintainer in {scope}.")
	ActionTeamParentSet        = audit_model.Define("team_parent_set", "Changed the parent of a team in {scope}.")
	ActionOrgRepoRoleRemove    = audit_model.Define("org_repo_role_remove", "Removed an all-repository role in {scope}.")
	ActionRoleUnassign         = audit_model.Define("role_unassign", "Removed a role in {scope}.")
)

// doer is the signed-in user of the request; nil records the unknown actor, as upstream audit.Record does.
func doer(ctx context.Context) *user_model.User {
	u, _ := middleware.GetContextData(ctx)[middleware.ContextDataKeySignedUser].(*user_model.User)
	return u
}

func recordMaintainerRemove(ctx context.Context, scope audit_model.EntityRef, teamID, uid int64) error {
	return slithub_audit.RecordTx(ctx, doer(ctx), ActionTeamMaintainerRemove, scope,
		map[string]any{"team_id": teamID, "user_id": uid, "maintainer": true},
		map[string]any{"team_id": teamID, "user_id": uid, "maintainer": false})
}

// recordRoleUnassign records one role_unassign per removed assignment row.
func recordRoleUnassign(ctx context.Context, scope audit_model.EntityRef, rows []*slithub_role_model.Assignment) error {
	for _, a := range rows {
		role := a.RoleKey
		if a.RoleID > 0 {
			role = fmt.Sprintf("role:%d", a.RoleID)
		}
		if err := slithub_audit.RecordTx(ctx, doer(ctx), ActionRoleUnassign, scope,
			map[string]any{"role": role, "target_type": a.TargetType, "target_id": a.TargetID, "principal_type": a.PrincipalType, "principal_id": a.PrincipalID},
			map[string]any{"role": "none", "target_type": a.TargetType, "target_id": a.TargetID, "principal_type": a.PrincipalType, "principal_id": a.PrincipalID}); err != nil {
			return err
		}
	}
	return nil
}

// RemoveTransferRows ends the roles of the old owner on a transferred repository and records each one on the old
// owner, in the transfer's transaction (X20a finding 9).
func RemoveTransferRows(ctx context.Context, repoID, oldOwnerID int64) error {
	rows, err := slithub_role_model.DeleteTransferRows(ctx, repoID, oldOwnerID)
	if err != nil {
		return err
	}
	return recordRoleUnassign(ctx, audit.ScopeFromUserID(ctx, oldOwnerID), rows)
}

// DeleteTeam removes the maintainer, parent and role assignment rows of a deleted team; its children become
// top-level (role rows: contract S29 section 4).
func DeleteTeam(ctx context.Context, t *organization.Team) error {
	maintainers, err := slithub_team_model.MaintainerIDs(ctx, t.ID)
	if err != nil {
		return err
	}
	parents, err := slithub_team_model.OrgParents(ctx, t.OrgID)
	if err != nil {
		return err
	}
	if err := slithub_team_model.DeleteTeamRows(ctx, t.ID); err != nil {
		return err
	}
	roles, err := slithub_role_model.DeleteTeamRows(ctx, t.ID)
	if err != nil {
		return err
	}
	scope := audit.ScopeFromUserID(ctx, t.OrgID)
	if err := recordRoleUnassign(ctx, scope, roles); err != nil {
		return err
	}
	for _, uid := range maintainers {
		if err := recordMaintainerRemove(ctx, scope, t.ID, uid); err != nil {
			return err
		}
	}
	for child, parent := range parents {
		if parent != t.ID {
			continue
		}
		if err := slithub_audit.RecordTx(ctx, doer(ctx), ActionTeamParentSet, scope,
			map[string]any{"team_id": child, "parent_id": t.ID},
			map[string]any{"team_id": child, "parent_id": int64(0)}); err != nil {
			return err
		}
	}
	return nil
}

// RemoveMember removes the maintainer row of a user leaving the team.
func RemoveMember(ctx context.Context, teamID, orgID, uid int64) error {
	has, err := slithub_team_model.IsMaintainer(ctx, teamID, uid)
	if err != nil || !has {
		return err
	}
	if err := slithub_team_model.DeleteMemberRows(ctx, teamID, uid); err != nil {
		return err
	}
	return recordMaintainerRemove(ctx, audit.ScopeFromUserID(ctx, orgID), teamID, uid)
}

// RemoveOrgUser removes the maintainer rows, the all-repository role and the organisation-scope role assignments
// of a user leaving the organisation (X15-04, D-136), and the user's delegation consent for it (X15-19).
func RemoveOrgUser(ctx context.Context, orgID, uid int64) error {
	teamIDs, err := slithub_team_model.MaintainerTeamIDs(ctx, orgID, uid)
	if err != nil {
		return err
	}
	role, err := slithub_team_model.GetRepoRole(ctx, orgID, uid)
	if err != nil {
		return err
	}
	if err := slithub_team_model.DeleteOrgUserRows(ctx, orgID, uid); err != nil {
		return err
	}
	orgRoles, err := slithub_role_model.DeleteOrgUserRows(ctx, orgID, uid)
	if err != nil {
		return err
	}
	// a consent is given to one membership and ends with it (D-143): a member who rejoins consents again
	if err := slithub_delegation_model.DeleteConsent(ctx, uid, orgID); err != nil {
		return err
	}
	scope := audit.ScopeFromUserID(ctx, orgID)
	for _, teamID := range teamIDs {
		if err := recordMaintainerRemove(ctx, scope, teamID, uid); err != nil {
			return err
		}
	}
	if err := recordRoleUnassign(ctx, scope, orgRoles); err != nil {
		return err
	}
	if role == nil {
		return nil
	}
	return slithub_audit.RecordTx(ctx, doer(ctx), ActionOrgRepoRoleRemove, scope,
		map[string]any{"user_id": uid, "permission": role.Mode.ToString()},
		map[string]any{"user_id": uid, "permission": "none"})
}
