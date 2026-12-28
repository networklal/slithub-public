// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package grouprole decides who is owner, maintainer or member of a group, ancestors included (F5 D8).
// It imports no models/organization, so models/organization can call it.
package grouprole

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
)

// ids is orgID and its ancestors, or orgID alone for a restricted doer.
func ids(doer *user_model.User, orgID int64) []int64 {
	if doer.IsRestricted {
		return []int64{orgID}
	}
	return append([]int64{orgID}, grouptree.Ancestors(orgID)...)
}

func teamModeCond(doer *user_model.User, orgID int64, mode perm.AccessMode) builder.Cond {
	return builder.Eq{"team_user.uid": doer.ID}.
		And(builder.In("team_user.org_id", ids(doer, orgID))).
		And(builder.Or(
			builder.Gte{"team.authorize": mode},
			// a team created with units keeps authorize none and carries the mode per unit (upstream assignTeamPermissionUnits); only the code unit counts (D8, X-05)
			builder.In("team.id", builder.Select("team_id").From("team_unit").Where(builder.Gte{"access_mode": mode}.And(builder.Eq{"type": unit.TypeCode}))),
		))
}

func hasTeamMode(ctx context.Context, doer *user_model.User, orgID int64, mode perm.AccessMode) (bool, error) {
	return db.GetEngine(ctx).Table("team_user").
		Join("INNER", "team", "team.id = team_user.team_id").
		Where(teamModeCond(doer, orgID, mode)).
		Exist()
}

// OwnerTeamQuery is the SQL form of IsOwner without the administrator case: the owner-team rows of doer in the
// group or an ancestor, for conditions built without a context (S13 BR-IAM-01-025).
func OwnerTeamQuery(doer *user_model.User, orgID int64) *builder.Builder {
	return builder.Select("team_user.id").From("team_user").
		Join("INNER", "team", "team.id = team_user.team_id").
		Where(teamModeCond(doer, orgID, perm.AccessModeOwner))
}

// IsOwner: site administrator, or member of an owner team of the group or an ancestor.
func IsOwner(ctx context.Context, doer *user_model.User, orgID int64) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if doer.IsAdmin {
		return true, nil
	}
	return hasTeamMode(ctx, doer, orgID, perm.AccessModeOwner)
}

// IsMaintainer: member of a team with write access or more of the group or an ancestor; owners pass.
func IsMaintainer(ctx context.Context, doer *user_model.User, orgID int64) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if doer.IsAdmin {
		return true, nil
	}
	return hasTeamMode(ctx, doer, orgID, perm.AccessModeWrite)
}

// IsMember: an org_user row for the group or an ancestor.
func IsMember(ctx context.Context, doer *user_model.User, orgID int64) (bool, error) {
	if doer == nil {
		return false, nil
	}
	return db.GetEngine(ctx).Table("org_user").
		Where(builder.Eq{"uid": doer.ID}.And(builder.In("org_id", ids(doer, orgID)))).
		Exist()
}

// MemberIDs lists the users IsMember accepts for orgID, restricted accounts by the group's own rows only.
func MemberIDs(ctx context.Context, orgID int64) ([]int64, error) {
	in := func(orgs []int64) builder.Cond {
		return builder.In("id", builder.Select("uid").From("org_user").Where(builder.In("org_id", orgs)))
	}
	cond := in([]int64{orgID})
	if anc := grouptree.Ancestors(orgID); len(anc) > 0 {
		cond = builder.Or(cond, in(anc).And(builder.Eq{"is_restricted": false}))
	}
	ids := make([]int64, 0)
	return ids, db.GetEngine(ctx).Table("`user`").Where(cond).Cols("id").Find(&ids)
}

// SeesByAncestor reports whether a non-restricted doer is a member of an ancestor of orgID (H8); it fails closed.
func SeesByAncestor(ctx context.Context, doer *user_model.User, orgID int64) bool {
	if doer == nil || doer.IsRestricted {
		return false
	}
	anc := grouptree.Ancestors(orgID)
	if len(anc) == 0 {
		return false
	}
	ok, err := db.GetEngine(ctx).Table("org_user").
		Where(builder.Eq{"uid": doer.ID}.And(builder.In("org_id", anc))).
		Exist()
	if err != nil {
		log.Error("slithub group ancestor member: %v", err)
		return false
	}
	return ok
}
