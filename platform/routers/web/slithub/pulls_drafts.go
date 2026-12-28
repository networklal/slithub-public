// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/services/context"
	slithub_prdashboard "gitea.dev/services/slithub/prdashboard"
)

// PullsShowDrafts saves whether the signed-in user's own drafts are shown on the personal page (BR-CR-01-023).
func PullsShowDrafts(ctx *context.Context) {
	show := ctx.FormString("show")
	if show != "true" && show != "false" {
		ctx.JSONError(ctx.Tr("slithub.pulls_dashboard.show_drafts_invalid"))
		return
	}
	if err := slithub_prdashboard.SetShowDrafts(ctx, ctx.Doer.ID, show == "true"); err != nil {
		ctx.ServerError("SetShowDrafts", err)
		return
	}
	ctx.JSONOK()
}
