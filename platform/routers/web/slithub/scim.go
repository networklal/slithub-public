// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
	slithub_scim "gitea.dev/services/slithub/scim"
)

// sessionKeySCIMNewToken holds a freshly generated SCIM token until the panel shows it once (S24 D13).
const sessionKeySCIMNewToken = "slithubScimNewToken"

// SCIMPanel feeds the SCIM panel of /-/admin/auths (BR-IAM-03-018 #1); a failure hides the panel.
func SCIMPanel(ctx *context.Context) {
	p, err := slithub_scim.Panel(ctx, ctx.Doer)
	if err != nil {
		log.Error("scim panel: %v", err)
		return
	}
	if tok, ok := ctx.Session.Get(sessionKeySCIMNewToken).(string); ok && tok != "" {
		p.NewToken = tok
		_ = ctx.Session.Delete(sessionKeySCIMNewToken)
	}
	ctx.Data["SlithubSCIM"] = p
}

// SCIMTokenPost generates or regenerates the SCIM token (BR-IAM-03-018 #1, #3).
func SCIMTokenPost(ctx *context.Context) {
	redirect := setting.AppSubURL + "/-/admin/auths"
	tok, err := slithub_scim.GenerateToken(ctx, ctx.Doer)
	if err != nil {
		var se *slithub_scim.Error
		if errors.As(err, &se) {
			ctx.Flash.Error(se.Detail)
		} else {
			log.Error("scim token: %v", err)
			ctx.Flash.Error(ctx.Tr("slithub.scim.generate_failed"))
		}
		ctx.Redirect(redirect)
		return
	}
	if err := ctx.Session.Set(sessionKeySCIMNewToken, tok); err != nil {
		ctx.ServerError("Session.Set", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.scim.generated"))
	ctx.Redirect(redirect)
}
