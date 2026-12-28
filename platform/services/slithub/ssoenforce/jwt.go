// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
)

// RevokedJWT reports whether a registry or LFS JWT of userID that is valid from notBefore (unix seconds, 0 when
// absent) was minted before a revocation of its user at the instance, or at ownerID and its ancestors when ownerID
// is not 0. A JWT names no credential, so any revocation of the user counts; a lookup error answers true (fail
// closed, contract X16 4.7, D-128).
func RevokedJWT(ctx context.Context, userID, notBefore, ownerID int64) bool {
	owners := []int64{0}
	if ownerID != 0 {
		owners = append(owners, ownerID)
		owners = append(owners, grouptree.Ancestors(ownerID)...)
	}
	newest, err := slithub_ssoenforce_model.NewestRevocation(ctx, userID, owners)
	if err != nil {
		log.Error("slithub jwt revocation lookup of user %d: %v", userID, err)
		return true
	}
	return newest != 0 && notBefore <= newest
}
