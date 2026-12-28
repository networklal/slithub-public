// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
)

// RefuseCreate answers Refuse for a repository created, migrated or forked into owner when owner is an
// organisation; creation in a user's namespace is never refused (contract X16 4.5, D-152).
func RefuseCreate(ctx context.Context, data map[string]any, sess session.RawStore, doer, owner *user_model.User) *Refusal {
	if owner == nil || !owner.IsOrganization() {
		return nil
	}
	return Refuse(ctx, Request{Data: data, Session: sess, Doer: doer, OwnerID: owner.ID})
}
