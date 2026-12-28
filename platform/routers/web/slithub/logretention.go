// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_runner "gitea.dev/services/slithub/runner"
)

const tplLogRetention templates.TplName = "slithub/help/log_retention"

// LogRetention lists where each log class is stored and for how long (GET /-/log-retention, BR-PLANS-06-015 #5).
func LogRetention(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.logs.title")
	ctx.Data["LogClasses"] = slithub_runner.LogClasses(ctx)
	ctx.HTML(http.StatusOK, tplLogRetention)
}
