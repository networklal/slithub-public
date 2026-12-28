// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package identity

import (
	"context"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
)

// Account deletion removes the user's pending sign-up hold and Git session (X4-29, A-52 c). slithub_deleted_bot_email
// has no cleaner: it keeps a deleted bot's address so its commits map to Ghost (BR-ADMIN-01-021).
func init() {
	erasure_model.RegisterCleaner("slithub_pending_signup", func(ctx context.Context, userID int64) (int64, error) {
		return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(PendingSignup))
	})
	erasure_model.RegisterCleaner("slithub_git_session", func(ctx context.Context, userID int64) (int64, error) {
		return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(GitSession))
	})
}
