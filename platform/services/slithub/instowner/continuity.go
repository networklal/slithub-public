// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package instowner holds the owner-continuity action of the instance owner (contract S37 section 4,
// BR-IAM-04-017): a site administrator adds an owner to an organisation whose Owners team has no member.
package instowner

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	org_model "gitea.dev/models/organization"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionOrgOwnerRestore records the owner-continuity action (contract S37 section 3).
var ActionOrgOwnerRestore = audit_model.Define("org_owner_restore", "Added an owner to {scope}, which had none.")

var (
	errHasOwner   = util.ErrorWrap(util.ErrAlreadyExist, "org: rule owner_continuity: the organisation already has an owner")
	errActiveUser = util.ErrorWrap(util.ErrUnprocessableContent, "user: rule active_user: the new owner must be an active individual account that is not an auditor")
	errAdminOnly  = util.ErrorWrap(util.ErrPermissionDenied, "org: rule site_admin: only a site administrator restores an owner")
)

// AddOwner adds u to the Owners team of org when that team has no member, and records org_owner_restore.
func AddOwner(ctx context.Context, doer *user_model.User, org *org_model.Organization, u *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return errAdminOnly
	}
	team, err := org.GetOwnerTeam(ctx)
	if err != nil {
		return err
	}
	if team.NumMembers > 0 {
		return errHasOwner
	}
	if u.IsOrganization() || !u.IsActive || slithub_role_model.IsAuditor(ctx, u) {
		return errActiveUser
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := org_service.AddTeamMember(ctx, team, u); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionOrgOwnerRestore, audit.ScopeFromUserID(ctx, org.ID),
			map[string]any{"owners": 0}, map[string]any{"user_id": u.ID})
	})
}
