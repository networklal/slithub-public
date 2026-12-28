// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
	slithub_switcher "gitea.dev/services/slithub/switcher"
)

// Switcher answers the project switcher and jump menu of the top bar (GET /-/switcher?q=&ids=, BR-SEARCH-04-001).
func Switcher(ctx *context.Context) {
	var keep func(*repo_model.Repository) bool
	if slithub_ssoenforce.Gated(ctx) {
		// a project of an owner whose single sign-on or address rule refuses this session is never named (A-379)
		refused := map[int64]bool{}
		keep = func(r *repo_model.Repository) bool {
			hide, ok := refused[r.OwnerID]
			if !ok {
				hide = slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Session: ctx.Session, Doer: ctx.Doer, OwnerID: r.OwnerID}) != nil
				refused[r.OwnerID] = hide
			}
			return !hide
		}
	}
	if ctx.DoerNeedTwoFactorAuth() {
		// a session whose second factor is overdue gets no access on any repository page, so no project is named
		keep = func(*repo_model.Repository) bool { return false }
	}
	res, err := slithub_switcher.Query(ctx, ctx.Doer, ctx.FormString("q"), slithub_switcher.ParseIDs(ctx.FormString("ids")), keep)
	if errors.Is(err, slithub_switcher.ErrQueryLength) {
		ctx.JSON(http.StatusBadRequest, map[string]string{"message": err.Error(), "url": setting.API.SwaggerURL})
		return
	}
	if err != nil {
		ctx.ServerError("slithub switcher Query", err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}
