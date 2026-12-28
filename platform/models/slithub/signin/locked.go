// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"

	"gitea.dev/models/db"
)

// LockedUserIDs returns the IDs of the accounts whose sign-in lock runs past nowUnix (BR-IAM-06-016 #1).
func LockedUserIDs(ctx context.Context, nowUnix int64) ([]int64, error) {
	var ids []int64
	err := db.GetEngine(ctx).Table("slithub_signin_lock").Where("locked_until_unix > ?", nowUnix).Cols("user_id").Find(&ids)
	return ids, err
}
