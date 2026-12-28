// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-COLLAB-02-001

import (
	"errors"
	"net/http"

	"gitea.dev/services/context"
	slithub_conversation "gitea.dev/services/slithub/conversation"
)

// SetActivityView stores the doer's activity filter or sort of issue and change request pages.
func SetActivityView(ctx *context.Context) {
	err := slithub_conversation.SetActivityView(ctx, ctx.Doer.ID, ctx.FormString("filter"), ctx.FormString("sort"))
	if errors.Is(err, slithub_conversation.ErrUnknownView) {
		refuseReply(ctx, http.StatusBadRequest, ctx.Locale.TrString("slithub.activity.unknown_view"))
		return
	} else if err != nil {
		ctx.ServerError("SetActivityView", err)
		return
	}
	ctx.JSONOK()
}
