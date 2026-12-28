// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	"gitea.dev/services/slithub/sizing"
)

const tplOpsDocs templates.TplName = "slithub/admin/ops_docs"

// SelfCheckSizing fills the sizing section of the self check page (hook in SelfCheck, BR-ADMIN-04-009 #1).
func SelfCheckSizing(ctx *context.Context) {
	rep, err := sizing.Check(ctx, ctx.Doer)
	if err != nil {
		ctx.Data["SlithubSizingError"] = err.Error()
		return
	}
	ctx.Data["Title"] = ctx.Tr("admin.self_check")
	ctx.Data["SlithubSizing"] = rep
}

// OpsDocs shows the operations documentation (GET /-/docs, BR-ADMIN-04-009 #2, BR-ADMIN-04-005).
func OpsDocs(ctx *context.Context) {
	doc, err := sizing.Requirements(ctx, ctx.Doer)
	if errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(nil)
		return
	} else if err != nil {
		ctx.ServerError("slithub sizing Requirements", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.opsdocs.title")
	ctx.Data["Doc"] = doc
	ctx.HTML(http.StatusOK, tplOpsDocs)
}
