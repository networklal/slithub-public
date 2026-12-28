// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/slithub/grouprole"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// IsTeamAdmin: site administrator, owner of the organisation, or maintainer of the team (not the Owners team).
func IsTeamAdmin(ctx context.Context, doer *user_model.User, team *organization.Team) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if owner, err := isOwner(ctx, doer, team.OrgID); err != nil || owner {
		return owner, err
	}
	if team.IsOwnerTeam() {
		return false, nil
	}
	return slithub_team_model.IsMaintainer(ctx, team.ID, doer.ID)
}

// teamHighestMode is the team's access mode, or the highest unit mode of a team created with units.
func teamHighestMode(ctx context.Context, team *organization.Team) perm.AccessMode {
	if team.AccessMode > perm.AccessModeNone {
		return team.AccessMode
	}
	_ = team.LoadUnits(ctx)
	m := perm.AccessModeNone
	for _, u := range team.Units {
		m = max(m, u.AccessMode)
	}
	return m
}

func errNotTeamAdmin(team *organization.Team, what string) error {
	return refuse(util.ErrPermissionDenied, "team", "maintainer", "only owners and team maintainers may %s this team", what)
}

// CheckTeamEdit lets owners edit a team and team maintainers change its name and description only (027 #1, #3).
// For a maintainer whose other fields are unchanged it clears them on the form, so upstream keeps the units.
func CheckTeamEdit(ctx context.Context, doer *user_model.User, team *organization.Team, form *api.EditTeamOption) error {
	owner, err := memberOrOwner(ctx, doer, team.OrgID)
	if err != nil || owner {
		return err
	}
	maint := false
	if !team.IsOwnerTeam() {
		if maint, err = slithub_team_model.IsMaintainer(ctx, team.ID, doer.ID); err != nil {
			return err
		}
	}
	if !maint {
		return errNotTeamAdmin(team, "edit team")
	}
	if err := team.LoadUnits(ctx); err != nil {
		return err
	}
	changed := len(form.Units) > 0 || len(form.UnitsMap) > 0 ||
		(form.Permission != "" && perm.ParseAccessMode(string(form.Permission)) != teamHighestMode(ctx, team)) ||
		(form.IncludesAllRepositories != nil && *form.IncludesAllRepositories != team.IncludesAllRepositories) ||
		(form.CanCreateOrgRepo != nil && *form.CanCreateOrgRepo != team.CanCreateOrgRepo) ||
		(form.Visibility != nil && organization.NormalizeTeamVisibility(*form.Visibility) != team.Visibility)
	if changed {
		return refuse(util.ErrPermissionDenied, "team", "maintainer_scope", "team maintainers change name and description only; permission, units and repository scope need an owner")
	}
	form.Permission, form.Units, form.UnitsMap = "", nil, nil
	form.IncludesAllRepositories, form.CanCreateOrgRepo, form.Visibility = nil, nil, nil
	return nil
}

// CheckTeamMemberChange guards adding (add) or removing a team member (027 #2, #4, 006 #1).
func CheckTeamMemberChange(ctx context.Context, doer *user_model.User, team *organization.Team, target *user_model.User, add bool) error {
	owner, err := memberOrOwner(ctx, doer, team.OrgID)
	if err != nil {
		return err
	}
	if !add {
		if err := CheckOwnerSelfChange(ctx, doer, team.OrgID, team, target); err != nil {
			return err
		}
	}
	if owner {
		return nil
	}
	ok, err := IsTeamAdmin(ctx, doer, team)
	if err != nil {
		return err
	}
	if !ok {
		return errNotTeamAdmin(team, "change members of")
	}
	if add {
		member, err := organization.IsOrganizationMember(ctx, team.OrgID, target.ID)
		if err != nil {
			return err
		}
		if !member {
			return refuse(invalid, "team", "member", "team maintainers add organisation members only; ask an owner to add %s", target.Name)
		}
	}
	return nil
}

// SetMaintainers promotes (on) or demotes team members as maintainers in one transaction.
func SetMaintainers(ctx context.Context, doer *user_model.User, team *organization.Team, users []*user_model.User, on bool) error {
	if _, err := memberOrOwner(ctx, doer, team.OrgID); err != nil {
		return err
	}
	ok, err := IsTeamAdmin(ctx, doer, team)
	if err != nil {
		return err
	}
	if !ok {
		return errNotTeamAdmin(team, "change maintainers of")
	}
	if team.IsOwnerTeam() {
		return refuse(invalid, "team", "owner_team", "the Owners team has no maintainers")
	}
	for _, u := range users {
		in, err := organization.IsTeamMember(ctx, team.OrgID, team.ID, u.ID)
		if err != nil {
			return err
		}
		if !in {
			return refuse(invalid, "team", "team_member", "%s is not a member of the team", u.Name)
		}
	}
	org, err := organization.GetOrgByID(ctx, team.OrgID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		for _, u := range users {
			changed, err := slithub_team_model.SetMaintainer(ctx, team.ID, team.OrgID, u.ID, on)
			if err != nil {
				return err
			}
			if !changed {
				continue
			}
			action := ActionTeamMaintainerAdd
			if !on {
				action = ActionTeamMaintainerRemove
			}
			if err := slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromUser(org.AsUser()),
				map[string]any{"team_id": team.ID, "user_id": u.ID, "maintainer": !on},
				map[string]any{"team_id": team.ID, "user_id": u.ID, "maintainer": on}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListMaintainers lists a team's maintainers to organisation members.
func ListMaintainers(ctx context.Context, doer *user_model.User, team *organization.Team, opts db.ListOptions) ([]*user_model.User, int64, error) {
	if _, err := memberOrOwner(ctx, doer, team.OrgID); err != nil {
		return nil, 0, err
	}
	return slithub_team_model.ListMaintainerUsers(ctx, team.ID, opts)
}

// CheckTeamCreate applies teams.creation (BR-IAM-04-028): owners always, members when the organisation allows it,
// and then only without repository scope and with permission and units at read at most (A-19: team modes grant packages).
func CheckTeamCreate(ctx context.Context, doer *user_model.User, org *organization.Organization, form *api.CreateTeamOption) error {
	owner, err := memberOrOwner(ctx, doer, org.ID)
	if err != nil || owner {
		return err
	}
	if registry.String(registry.KeyTeamsCreation, slithub_team_model.OrgScope(org.ID)) == registry.TeamsCreationMembers {
		if form.IncludesAllRepositories || form.CanCreateOrgRepo {
			return refuse(util.ErrPermissionDenied, "team", registry.KeyTeamsCreation, "members create teams without repository scope")
		}
		// Team modes also grant organisation packages without any repository link, so a member's team stays at read.
		if perm.ParseAccessMode(string(form.Permission)) > perm.AccessModeRead {
			return refuse(util.ErrPermissionDenied, "team", registry.KeyTeamsCreation, "members create teams with read permission only")
		}
		for _, p := range form.UnitsMap {
			if perm.ParseAccessMode(p) > perm.AccessModeRead {
				return refuse(util.ErrPermissionDenied, "team", registry.KeyTeamsCreation, "members create teams with read units only")
			}
		}
		return nil
	}
	return refuse(util.ErrPermissionDenied, "team", registry.KeyTeamsCreation, "only owners may create teams in %s", org.Name)
}

// CreateTeam creates the team and, for a non-owner creator, the member and maintainer rows in one transaction
// (X8-22): a failed creator-row write leaves no team. NewTeam's own db.WithTx joins the outer transaction.
func CreateTeam(ctx context.Context, doer *user_model.User, team *organization.Team) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := org_service.NewTeam(ctx, team); err != nil {
			return err
		}
		return afterTeamCreate(ctx, doer, team)
	})
}

// afterTeamCreate makes a non-owner creator member and maintainer of the new team, in one transaction.
func afterTeamCreate(ctx context.Context, doer *user_model.User, team *organization.Team) error {
	if owner, err := isOwner(ctx, doer, team.OrgID); err != nil || owner {
		return err
	}
	if member, err := grouprole.IsMember(ctx, doer, team.OrgID); err != nil || !member {
		return err
	}
	org, err := organization.GetOrgByID(ctx, team.OrgID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := org_service.AddTeamMember(ctx, team, doer); err != nil {
			return err
		}
		if _, err := slithub_team_model.SetMaintainer(ctx, team.ID, team.OrgID, doer.ID, true); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionTeamMaintainerAdd, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"team_id": team.ID, "user_id": doer.ID, "maintainer": false},
			map[string]any{"team_id": team.ID, "user_id": doer.ID, "maintainer": true})
	})
}
