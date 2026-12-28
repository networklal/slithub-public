// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// DeleteUserSessions deletes every slithub_sso_session row of the user: the row is shared by all web sessions of
// the user, so ending one ends password Git and API access that the SSO sign-in gave (contract X16 4.2, D-150).
func DeleteUserSessions(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Session))
}

// NewestRevocation answers the newest revoked_unix of the user's revocation rows at one of ownerIDs, 0 when none
// (contract X16 4.7, D-128).
func NewestRevocation(ctx context.Context, userID int64, ownerIDs []int64) (int64, error) {
	if len(ownerIDs) == 0 {
		return 0, nil
	}
	var newest int64
	_, err := db.GetEngine(ctx).Table("slithub_sso_revocation").
		Where(builder.Eq{"user_id": userID}.And(builder.In("owner_id", ownerIDs))).
		Select("COALESCE(MAX(revoked_unix), 0)").Get(&newest)
	return newest, err
}
