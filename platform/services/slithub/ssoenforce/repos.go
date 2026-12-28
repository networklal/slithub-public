// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"

	"xorm.io/builder"
)

// VisibleRepoOwners is VisibleNotifications for repository lists: a condition that keeps, of the owners of the
// repositories matching cond, those the web request may see, so that count and paging never include what an enforcing
// unit hides. It is nil while nothing enforces; a lookup error matches nothing (fail closed).
func VisibleRepoOwners(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, cond builder.Cond) builder.Cond {
	if !Gated(ctx) {
		return nil
	}
	var owners []int64
	if err := db.GetEngine(ctx).Table("repository").Where(cond).Distinct("owner_id").Find(&owners); err != nil {
		log.Error("slithub repository owners: %v", err)
		return builder.Expr("1 = 0")
	}
	isHidden := hidden(ctx, data, sess, doer)
	visible := make([]int64, 0, len(owners))
	for _, o := range owners {
		if !isHidden(o) {
			visible = append(visible, o)
		}
	}
	return builder.In("`repository`.owner_id", visible)
}
