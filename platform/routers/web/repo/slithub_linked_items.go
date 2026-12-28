// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-012

import (
	repo_model "gitea.dev/models/repo"
	"gitea.dev/services/context"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// linkedItemKeep drops the linked items of an owner whose single sign-on or address rule refuses this session
// (BR-CR-01-012, A-379); nil when no rule gates the session.
func linkedItemKeep(ctx *context.Context) func(*repo_model.Repository) bool {
	if !slithub_ssoenforce.Gated(ctx) {
		return nil
	}
	refused := map[int64]bool{}
	return func(r *repo_model.Repository) bool {
		hide, ok := refused[r.OwnerID]
		if !ok {
			hide = slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Session: ctx.Session, Doer: ctx.Doer, OwnerID: r.OwnerID}) != nil
			refused[r.OwnerID] = hide
		}
		return !hide
	}
}
