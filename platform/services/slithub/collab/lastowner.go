// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	erasure_model "gitea.dev/models/slithub/erasure"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// takeOverAllowed rules out every refusal SubmitDelete can give with purge, so a takeover never precedes a refused
// delete (Reading (004 #2, no side effect on refusal)).
func takeOverAllowed(ctx context.Context, doer, u *user_model.User, purge bool) (bool, error) {
	if !purge || doer == nil || !doer.IsAdmin || u == nil || u.ID <= 0 || u.ID == doer.ID || u.IsOrganization() {
		return false, nil
	}
	if err := adminflag.RefuseLastAdmin(ctx, u); user_model.IsErrDeleteLastAdminUser(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	open, err := erasure_model.HasOpen(ctx, u.ID)
	return err == nil && !open, err
}

// TakeOverSoleOwnedOrgs adds the acting administrator to the Owners team of every organisation (root or subgroup)
// whose Owners team holds u alone, before an administrator purge delete of u (BR-ORG-02-004 #2); one
// org_owner_takeover event per organisation, one transaction for all. It never refuses: it writes nothing and
// returns nil unless the delete will pass SubmitDelete's checks.
func TakeOverSoleOwnedOrgs(ctx context.Context, doer, u *user_model.User, purge bool) error {
	if ok, err := takeOverAllowed(ctx, doer, u, purge); err != nil || !ok {
		return err
	}
	teams, err := slithub_team_model.SoleOwnerTeams(ctx, u.ID)
	if err != nil || len(teams) == 0 {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		for _, team := range teams {
			if err := org_service.AddTeamMember(ctx, team, doer); err != nil {
				return err
			}
			org, err := organization.GetOrgByID(ctx, team.OrgID)
			if err != nil {
				return err
			}
			if err := slithub_audit.RecordTx(ctx, doer, ActionOrgOwnerTakeover, audit.ScopeFromUser(org.AsUser()),
				map[string]any{"owner_ids": []int64{u.ID}},
				map[string]any{"owner_ids": []int64{u.ID, doer.ID}, "deleted_user_id": u.ID}); err != nil {
				return err
			}
		}
		return nil
	})
}
