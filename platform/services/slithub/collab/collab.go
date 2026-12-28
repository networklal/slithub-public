// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package collab holds the business rules of team maintainers, nested teams, owner continuity, base permission,
// all-repository roles and the repository access list (contract S14 section 4). Web and REST call the same
// functions; each takes the doer and checks permission itself (R5).
package collab

import (
	"context"
	"fmt"
	"slices"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	slithub_teamrows "gitea.dev/services/slithub/teamrows"
)

var (
	ActionTeamMaintainerAdd    = audit_model.Define("team_maintainer_add", "Made a member maintainer of a team in {scope}.")
	ActionTeamMaintainerRemove = slithub_teamrows.ActionTeamMaintainerRemove
	ActionTeamParentSet        = slithub_teamrows.ActionTeamParentSet
	ActionOrgOwnersPromote     = audit_model.Define("org_owners_promote", "Promoted members to owner of {scope}.")
	ActionOrgRepoRoleSet       = audit_model.Define("org_repo_role_set", "Set an all-repository role in {scope}.")
	ActionOrgRepoRoleRemove    = slithub_teamrows.ActionOrgRepoRoleRemove
	ActionOrgOwnerTakeover     = audit_model.Define("org_owner_takeover", "An administrator became owner of {scope} when its last owner was deleted.")
	ActionGroupMemberAdd       = audit_model.Define("group_member_add", "Added a member to {scope}.")
)

// RuleError is a refusal naming the rule that failed; Kind maps to the status code.
type RuleError struct {
	Kind error
	Rule string
	Msg  string
}

func (e *RuleError) Error() string { return e.Msg }
func (e *RuleError) Unwrap() error { return e.Kind }

// refuse builds a RuleError with Msg "<object>: rule <rule>: <text>".
func refuse(kind error, object, rule, format string, args ...any) error {
	return &RuleError{Kind: kind, Rule: rule, Msg: object + ": rule " + rule + ": " + fmt.Sprintf(format, args...)}
}

// invalid is the 422 kind (validation of a request the caller may make).
var invalid = util.ErrUnprocessableContent

// isOwner: site administrator or owner of the organisation (F5 D8, ancestors included).
func isOwner(ctx context.Context, doer *user_model.User, orgID int64) (bool, error) {
	return grouprole.IsOwner(ctx, doer, orgID)
}

// visible fails with ErrNotExist when the doer may not see the organisation.
func visible(ctx context.Context, doer *user_model.User, orgID int64) error {
	if doer == nil {
		return util.ErrNotExist
	}
	org, err := organization.GetOrgByID(ctx, orgID)
	if err != nil {
		if organization.IsErrOrgNotExist(err) {
			return util.ErrNotExist
		}
		return err
	}
	if !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
		return util.ErrNotExist
	}
	return nil
}

// memberOrOwner fails with ErrNotExist for a doer who is neither member nor owner (R6: no existence leak).
func memberOrOwner(ctx context.Context, doer *user_model.User, orgID int64) (owner bool, err error) {
	if err := visible(ctx, doer, orgID); err != nil {
		return false, err
	}
	if owner, err = isOwner(ctx, doer, orgID); err != nil || owner {
		return owner, err
	}
	member, err := grouprole.IsMember(ctx, doer, orgID)
	if err != nil {
		return false, err
	}
	if !member {
		return false, util.ErrNotExist
	}
	return false, nil
}

// teamUIDs lists the member IDs of a team, sorted.
func teamUIDs(ctx context.Context, teamID int64) ([]int64, error) {
	ids := make([]int64, 0)
	if err := db.GetEngine(ctx).Table("team_user").Where("team_id = ?", teamID).Cols("uid").Find(&ids); err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return ids, nil
}
