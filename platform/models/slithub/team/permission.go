// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team

import (
	"context"

	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// OrgScope is the registry scope of an organisation with its ancestor groups (F5 D12).
func OrgScope(orgID int64) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: orgID, OrgID: orgID, Groups: grouptree.Ancestors(orgID)}
}

// BasePermission is the org.base_permission of the organisation as an access mode.
func BasePermission(orgID int64) perm.AccessMode {
	v := registry.String(registry.KeyOrgBasePermission, OrgScope(orgID))
	if v == registry.BasePermissionNone {
		return perm.AccessModeNone
	}
	return perm.ParseAccessMode(v, perm.AccessModeRead, perm.AccessModeWrite, perm.AccessModeAdmin)
}

// ReachesRepo reports whether a team gives access to the repository by itself.
func ReachesRepo(ctx context.Context, t *organization.Team, repoID int64) bool {
	return t.IsOwnerTeam() || t.IncludesAllRepositories || organization.HasTeamRepo(ctx, t.OrgID, t.ID, repoID)
}

// ExtendRepoPermission (contract S14 Reading (b)) adds to the doer's teams the ancestor teams that reach the
// repository and raises the floor by the base permission and the all-repository role of a non-restricted member.
func ExtendRepoPermission(ctx context.Context, teams organization.TeamList, repo *repo_model.Repository, user *user_model.User, floor perm.AccessMode) (organization.TeamList, perm.AccessMode, error) {
	if user == nil {
		return teams, floor, nil
	}
	floor, err := tokenBotFloor(ctx, teams, user, floor) // slithub: BR-REPO-03-029
	if err != nil {                                      // slithub: BR-REPO-03-029
		return teams, floor, err // slithub: BR-REPO-03-029
	} // slithub: BR-REPO-03-029
	if !user.IsRestricted {
		base := BasePermission(repo.OwnerID)
		orgIDs := append([]int64{repo.OwnerID}, grouptree.Ancestors(repo.OwnerID)...)
		role, err := RepoRole(ctx, user.ID, orgIDs)
		if err != nil {
			return teams, floor, err
		}
		if base > perm.AccessModeNone || role > perm.AccessModeNone {
			member, err := grouprole.IsMember(ctx, user, repo.OwnerID)
			if err != nil {
				return teams, floor, err
			}
			if member {
				floor = max(floor, base, role)
			}
		}
	}

	parents, err := OrgParents(ctx, repo.OwnerID)
	if err != nil || len(parents) == 0 {
		return teams, floor, err
	}
	own, err := organization.GetUserOrgTeams(ctx, repo.OwnerID, user.ID)
	if err != nil {
		return teams, floor, err
	}
	have := make(map[int64]bool, len(teams))
	for _, t := range teams {
		have[t.ID] = true
	}
	for _, t := range own {
		for _, aid := range Ancestors(parents, t.ID) {
			if have[aid] {
				continue
			}
			have[aid] = true
			a, err := organization.GetTeamByID(ctx, aid)
			if err != nil {
				if organization.IsErrTeamNotExist(err) {
					continue
				}
				return teams, floor, err
			}
			// same organisation only; a forged cross-organisation link is ignored
			if a.OrgID == repo.OwnerID && !a.IsOwnerTeam() && ReachesRepo(ctx, a, repo.ID) {
				teams = append(teams, a)
			}
		}
	}
	return teams, floor, nil
}

// tokenBotFloor gives the bot of a group token whose role is repository administrator that access on the
// repositories of its own team, as the bot of a project token has it (BR-REPO-03-029, A-418 (1)). Team membership
// alone lifts the unit modes only; weaker roles and every other account gain nothing.
func tokenBotFloor(ctx context.Context, teams organization.TeamList, user *user_model.User, floor perm.AccessMode) (perm.AccessMode, error) {
	if !user.IsTypeBot() || floor >= perm.AccessModeAdmin {
		return floor, nil
	}
	for _, t := range teams {
		if t.AccessMode < perm.AccessModeAdmin {
			continue
		}
		row, err := tokenscope.GetResourceToken(ctx, user.ID)
		if err != nil {
			return floor, err
		}
		if row != nil && row.TeamID == t.ID {
			return perm.AccessModeAdmin, nil
		}
	}
	return floor, nil
}
