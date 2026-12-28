// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package migrator records every grant and revoke of the migration permission, the team right to create
// organisation repositories (contract W18-MIG04b D7, BR-MIG-04-014). services/org calls it inside its transaction.
package migrator // slithub: BR-MIG-04-014

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionGrant  = audit_model.Define("migrator_grant", "Granted the migration permission to {grantee} in {scope}.")
	ActionRevoke = audit_model.Define("migrator_revoke", "Revoked the migration permission from {grantee} in {scope}.")
)

// record writes one event; u is nil for an event about the team itself. The Owners team is no migrator team.
func record(ctx context.Context, t *organization.Team, u *user_model.User, grant bool) error {
	if t.IsOwnerTeam() {
		return nil
	}
	action, grantee, userID := ActionRevoke, "team "+t.Name, int64(0)
	if grant {
		action = ActionGrant
	}
	if u != nil {
		grantee, userID = u.Name+" through team "+t.Name, u.ID
	}
	state := func(can bool) map[string]any {
		return map[string]any{"can_migrate": can, "team_id": t.ID, "user_id": userID}
	}
	return slithub_audit.RecordTxWith(ctx, audit.DoerFromContext(ctx), action, audit.ScopeFromUserID(ctx, t.OrgID),
		state(!grant), state(grant), map[string]any{"grantee": grantee})
}

// TeamCreated records the grant of a new team that has the right.
func TeamCreated(ctx context.Context, t *organization.Team) error {
	if !t.CanCreateOrgRepo {
		return nil
	}
	return record(ctx, t, nil, true)
}

// TeamUpdated records a change of the right; was is its value before the update.
func TeamUpdated(ctx context.Context, t *organization.Team, was bool) error {
	if t.CanCreateOrgRepo == was {
		return nil
	}
	return record(ctx, t, nil, t.CanCreateOrgRepo)
}

// TeamDeleted records one line: its members lose the right with the team.
func TeamDeleted(ctx context.Context, t *organization.Team) error {
	if !t.CanCreateOrgRepo {
		return nil
	}
	return record(ctx, t, nil, false)
}

// MemberAdded records that u got the right by joining the team.
func MemberAdded(ctx context.Context, t *organization.Team, u *user_model.User) error {
	if !t.CanCreateOrgRepo {
		return nil
	}
	return record(ctx, t, u, true)
}

// MemberRemoved records that u lost the right by leaving the team.
func MemberRemoved(ctx context.Context, t *organization.Team, u *user_model.User) error {
	if !t.CanCreateOrgRepo {
		return nil
	}
	return record(ctx, t, u, false)
}
