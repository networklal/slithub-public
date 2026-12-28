// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"

	"xorm.io/builder"
)

// InheritsOwner is IsOwner with errors logged and read as false (fail closed), for the organisation context
// (BR-ORG-02-012 #1).
func InheritsOwner(ctx context.Context, doer *user_model.User, orgID int64) bool {
	ok, err := IsOwner(ctx, doer, orgID)
	if err != nil {
		log.Error("slithub group inherited owner: %v", err)
		return false
	}
	return ok
}

// ModeIn is uid's highest D8 role in the one group orgID, ancestors left out: owner, write (maintainer), read
// (an org_user row only), else none (BR-ORG-02-012 role of a membership row).
func ModeIn(ctx context.Context, uid, orgID int64) (perm.AccessMode, error) {
	for _, mode := range []perm.AccessMode{perm.AccessModeOwner, perm.AccessModeWrite} {
		ok, err := db.GetEngine(ctx).Table("team_user").
			Join("INNER", "team", "team.id = team_user.team_id").
			Where(builder.Eq{"team_user.uid": uid, "team_user.org_id": orgID}.And(builder.Or(
				builder.Gte{"team.authorize": mode},
				builder.In("team.id", builder.Select("team_id").From("team_unit").Where(builder.Gte{"access_mode": mode}.And(builder.Eq{"type": unit.TypeCode}))),
			))).Exist()
		if err != nil {
			return perm.AccessModeNone, err
		}
		if ok {
			return mode, nil
		}
	}
	ok, err := db.GetEngine(ctx).Table("org_user").Where(builder.Eq{"uid": uid, "org_id": orgID}).Exist()
	if err != nil || !ok {
		return perm.AccessModeNone, err
	}
	return perm.AccessModeRead, nil
}
