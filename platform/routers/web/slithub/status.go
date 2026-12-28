// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"

	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
)

const tplStatus403 templates.TplName = "slithub/status/403"

// AdminForbidden renders the 403 page with the application shell for a browser (an Accept value holds text/html)
// and reports true; any other request is left untouched for the upstream plain 403 (BR-ADMIN-01-001 #6).
func AdminForbidden(ctx *context.Context) bool {
	for _, part := range ctx.Req.Header["Accept"] {
		if strings.Contains(part, "text/html") {
			ctx.Data["Title"] = ctx.Tr("slithub.status.forbidden")
			ctx.HTML(http.StatusForbidden, tplStatus403)
			return true
		}
	}
	return false
}
