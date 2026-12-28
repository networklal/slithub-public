// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"html/template"
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
)

// ActivationRedirect sends an anonymous e-mail-confirmation sign-up to the sign-in page with the confirmation text
// (contract S17, D-51, BR-IAM-02-027); false for a signed-in doer, whose page is rendered as upstream does.
func ActivationRedirect(ctx *context.Context, msg template.HTML) bool {
	if ctx.Doer != nil {
		return false
	}
	ctx.Flash.Info(msg)
	ctx.Redirect(setting.AppSubURL+"/user/login", http.StatusSeeOther)
	return true
}
