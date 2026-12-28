// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	"gitea.dev/models/db"
	org_model "gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"

	"xorm.io/builder"
)

// KeyInstanceOwnerMark is the role key of the instance-owner mark: an instance-scope user row (target_id 0) on a
// site administrator (contract S37 section 2, Reading 017, D-123). It adds no repository grant.
const KeyInstanceOwnerMark = KeyOwner

// HasMark reports whether user uid carries the instance-owner mark.
func HasMark(ctx context.Context, uid int64) (bool, error) {
	return db.GetEngine(ctx).Table("slithub_role_assignment").Where(builder.Eq{
		"target_type": ScopeInstance, "target_id": 0, "principal_type": PrincipalUser, "principal_id": uid,
		"role_key": KeyInstanceOwnerMark, "role_id": 0,
	}).Exist()
}

// BarredInstanceOwner reports whether u is a marked site administrator who is not a member of the organisation
// ownerID or of one of its ancestor groups: such a user loses the administrator bypass on that organisation's
// settings and content. A personal owner is never barred. A read error answers true (fail closed).
func BarredInstanceOwner(ctx context.Context, u *user_model.User, ownerID int64) bool {
	if u == nil || !u.IsAdmin || ownerID <= 0 {
		return false
	}
	marked, err := HasMark(ctx, u.ID)
	if err != nil {
		log.Error("slithub instance owner: mark of %d: %v", u.ID, err)
		return true
	}
	if !marked {
		return false
	}
	isOrg, err := db.GetEngine(ctx).Table("user").Where(builder.Eq{"id": ownerID, "type": user_model.UserTypeOrganization}).Exist()
	if err != nil {
		log.Error("slithub instance owner: owner %d: %v", ownerID, err)
		return true
	}
	if !isOrg {
		return false
	}
	member, err := db.GetEngine(ctx).Table("org_user").Where(builder.Eq{"uid": u.ID}.And(builder.In("org_id", orgAndAncestors(ownerID)))).Exist()
	if err != nil {
		log.Error("slithub instance owner: membership of %d in %d: %v", u.ID, ownerID, err)
		return true
	}
	return !member
}

// InstanceOwnerView is u, or a shallow copy with IsAdmin false when u is barred on repo's owner. The copy is never
// written back.
func InstanceOwnerView(ctx context.Context, u *user_model.User, repo *repo_model.Repository) *user_model.User {
	if u == nil || !u.IsAdmin || repo == nil || !BarredInstanceOwner(ctx, u, repo.OwnerID) {
		return u
	}
	c := *u
	c.IsAdmin = false
	return &c
}

// BarredTarget is the target resolver of the context hooks: the owner is org, else the team's organisation, else
// the repository owner (the order reqOrgOwnership uses); no target (admin routes) is never barred.
func BarredTarget(ctx context.Context, u *user_model.User, org *org_model.Organization, team *org_model.Team, repo *repo_model.Repository) bool {
	if u == nil || !u.IsAdmin {
		return false
	}
	var id int64
	switch {
	case org != nil:
		id = org.ID
	case team != nil:
		id = team.OrgID
	case repo != nil:
		id = repo.OwnerID
	default:
		return false
	}
	return BarredInstanceOwner(ctx, u, id)
}
