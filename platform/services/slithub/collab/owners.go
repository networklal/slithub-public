// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/convert"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// CheckOwnerSelfChange refuses an owner removing their own owner role: from the Owners team (team set) or from
// the organisation (team nil) (006 #1). Another owner may do it.
func CheckOwnerSelfChange(ctx context.Context, doer *user_model.User, orgID int64, team *organization.Team, target *user_model.User) error {
	if doer == nil || target == nil || target.ID != doer.ID || (team != nil && !team.IsOwnerTeam()) {
		return nil
	}
	owner, err := organization.IsOrganizationOwner(ctx, orgID, doer.ID)
	if err != nil || !owner {
		return err
	}
	return refuse(util.ErrPermissionDenied, "org", "owner_self_role", "an owner cannot change their own role; another owner must do it")
}

// ownerGuard: visible organisation and owner doer.
func ownerGuard(ctx context.Context, doer *user_model.User, org *organization.Organization, what string) error {
	if err := visible(ctx, doer, org.ID); err != nil {
		return err
	}
	owner, err := isOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !owner {
		return refuse(util.ErrPermissionDenied, "org", "owner", "only owners %s", what)
	}
	return nil
}

func checkMember(ctx context.Context, org *organization.Organization, u *user_model.User) error {
	member, err := organization.IsOrganizationMember(ctx, org.ID, u.ID)
	if err != nil {
		return err
	}
	if !member {
		return refuse(invalid, "org", "member", "%s is not a member of %s", u.Name, org.Name)
	}
	return nil
}

// PromoteOwners adds the selected members to the Owners team, all or none (006 #2).
func PromoteOwners(ctx context.Context, doer *user_model.User, org *organization.Organization, users []*user_model.User) error {
	if err := ownerGuard(ctx, doer, org, "promote members to owner"); err != nil {
		return err
	}
	if len(users) == 0 {
		return refuse(invalid, "org", "usernames", "select at least one member")
	}
	for _, u := range users {
		if err := checkMember(ctx, org, u); err != nil {
			return err
		}
	}
	owners, err := organization.GetOwnerTeam(ctx, org.ID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := teamUIDs(ctx, owners.ID)
		if err != nil {
			return err
		}
		for _, u := range users {
			if err := org_service.AddTeamMember(ctx, owners, u); err != nil {
				return err
			}
		}
		after, err := teamUIDs(ctx, owners.ID)
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionOrgOwnersPromote, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"owner_ids": before}, map[string]any{"owner_ids": after})
	})
}

// SetAllRepoRole gives a non-restricted member a role on every repository of the organisation (005).
func SetAllRepoRole(ctx context.Context, doer *user_model.User, org *organization.Organization, target *user_model.User, permission string) (*api.SlithubAllRepoRole, error) {
	if err := ownerGuard(ctx, doer, org, "assign all-repository roles"); err != nil {
		return nil, err
	}
	if err := checkMember(ctx, org, target); err != nil {
		return nil, err
	}
	if target.IsRestricted {
		return nil, refuse(invalid, "org", "restricted", "restricted accounts get access per repository or team")
	}
	mode := perm.ParseAccessMode(permission, perm.AccessModeRead, perm.AccessModeWrite, perm.AccessModeAdmin)
	if mode == perm.AccessModeNone {
		return nil, refuse(invalid, "org", "permission", "one of read, write, admin")
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		old, err := slithub_team_model.GetRepoRole(ctx, org.ID, target.ID)
		if err != nil {
			return err
		}
		before := "none"
		if old != nil {
			before = old.Mode.ToString()
		}
		if err := slithub_team_model.SetRepoRole(ctx, org.ID, target.ID, mode, doer.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionOrgRepoRoleSet, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"user_id": target.ID, "permission": before},
			map[string]any{"user_id": target.ID, "permission": mode.ToString()})
	}); err != nil {
		return nil, err
	}
	return &api.SlithubAllRepoRole{User: convert.ToUser(ctx, target, doer), Permission: mode.ToString()}, nil
}

// RemoveAllRepoRole removes a user's all-repository role; ErrNotExist when there is none.
func RemoveAllRepoRole(ctx context.Context, doer *user_model.User, org *organization.Organization, target *user_model.User) error {
	if err := ownerGuard(ctx, doer, org, "assign all-repository roles"); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := slithub_team_model.GetRepoRole(ctx, org.ID, target.ID)
		if err != nil {
			return err
		}
		if old == nil {
			return util.ErrNotExist
		}
		if _, err := slithub_team_model.DeleteRepoRole(ctx, org.ID, target.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionOrgRepoRoleRemove, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"user_id": target.ID, "permission": old.Mode.ToString()},
			map[string]any{"user_id": target.ID, "permission": "none"})
	})
}

// ListAllRepoRoles lists the all-repository roles of an organisation to its owners.
func ListAllRepoRoles(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*api.SlithubAllRepoRole, int64, error) {
	if err := ownerGuard(ctx, doer, org, "assign all-repository roles"); err != nil {
		return nil, 0, err
	}
	rows, total, err := slithub_team_model.ListRepoRoles(ctx, org.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*api.SlithubAllRepoRole, 0, len(rows))
	for _, r := range rows {
		u, err := user_model.GetUserByID(ctx, r.UID)
		if err != nil {
			return nil, 0, err
		}
		res = append(res, &api.SlithubAllRepoRole{User: convert.ToUser(ctx, u, doer), Permission: r.Mode.ToString()})
	}
	return res, total, nil
}
