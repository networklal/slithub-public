// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	std_context "context" // slithub: BR-GOV-02-001
	"net/http"

	"gitea.dev/models/db"
	"gitea.dev/models/webhook"
	"gitea.dev/modules/log" // slithub: BR-GOV-02-001
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit" // slithub: BR-GOV-02-001
)

const (
	tplSettingsHooks templates.TplName = "user/settings/hooks"
)

// Webhooks render webhook list page
func Webhooks(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("settings_title")
	ctx.Data["PageIsSettingsHooks"] = true
	ctx.Data["BaseLink"] = setting.AppSubURL + "/user/settings/hooks"
	ctx.Data["BaseLinkNew"] = setting.AppSubURL + "/user/settings/hooks"
	ctx.Data["Description"] = ctx.Tr("settings.hooks.desc")

	ws, err := db.Find[webhook.Webhook](ctx, webhook.ListWebhookOptions{OwnerID: ctx.Doer.ID})
	if err != nil {
		ctx.ServerError("ListWebhooksByOpts", err)
		return
	}

	ctx.Data["Webhooks"] = ws
	ctx.HTML(http.StatusOK, tplSettingsHooks)
}

// DeleteWebhook response for delete webhook
func DeleteWebhook(ctx *context.Context) {
	hook, err := webhook.GetWebhookByOwnerID(ctx, ctx.Doer.ID, ctx.FormInt64("id"))
	if err != nil {
		ctx.Flash.Error("GetWebhookByOwnerID: " + err.Error())
	} else if err := slithub_audit.ChangeWebhook(ctx, slithub_audit.SystemWebhookKind(), hook, func(dbCtx std_context.Context) error { // slithub: BR-GOV-02-001
		return webhook.DeleteWebhookByOwnerID(dbCtx, ctx.Doer.ID, hook.ID) // slithub: BR-GOV-02-001
	}); err != nil { // slithub: BR-GOV-02-001
		log.Error("DeleteWebhookByOwnerID: %v", err) // slithub: BR-GOV-02-001
		ctx.Flash.Error(ctx.Tr("error.occurred"))    // slithub: BR-GOV-02-001
	} else {
		ctx.Flash.Success(ctx.Tr("repo.settings.webhook_deletion_success"))
	}

	ctx.JSONRedirect(setting.AppSubURL + "/user/settings/hooks")
}
