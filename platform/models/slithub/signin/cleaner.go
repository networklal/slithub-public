// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
)

// Account deletion removes the user's sessions, lock and two-factor grace rows (X4-29, A-52 c; replaces the S4
// hook in services/user/user.go).
func init() {
	erasure_model.RegisterCleaner("slithub_session", DeleteUserRows)
	erasure_model.RegisterCleaner("slithub_signin_lock", func(ctx context.Context, userID int64) (int64, error) {
		return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(SigninLock))
	})
	erasure_model.RegisterCleaner("slithub_twofactor_grace", func(ctx context.Context, userID int64) (int64, error) {
		return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(TwofactorGrace))
	})
}
