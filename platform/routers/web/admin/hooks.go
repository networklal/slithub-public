// Copyright 2018 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	std_context "context" // slithub: BR-GOV-02-001
	"net/http"

	"gitea.dev/models/webhook"
	"gitea.dev/modules/log" // slithub: BR-GOV-02-001
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit" // slithub: BR-GOV-02-001
)

const (
	// tplAdminHooks template path to render hook settings
	tplAdminHooks templates.TplName = "admin/hooks"
)

// DefaultOrSystemWebhooks renders both admin default and system webhook list pages
func DefaultOrSystemWebhooks(ctx *context.Context) {
	var err error

	ctx.Data["Title"] = ctx.Tr("admin.hooks")
	ctx.Data["PageIsAdminSystemHooks"] = true
	ctx.Data["PageIsAdminDefaultHooks"] = true

	def := make(map[string]any, len(ctx.Data))
	sys := make(map[string]any, len(ctx.Data))
	for k, v := range ctx.Data {
		def[k] = v
		sys[k] = v
	}

	sys["Title"] = ctx.Tr("admin.systemhooks")
	sys["Description"] = ctx.Tr("admin.systemhooks.desc", "https://docs.gitea.com/usage/webhooks")
	sys["Webhooks"], err = webhook.GetSystemWebhooks(ctx, optional.None[bool]())
	sys["BaseLink"] = setting.AppSubURL + "/-/admin/hooks"
	sys["BaseLinkNew"] = setting.AppSubURL + "/-/admin/system-hooks"
	if err != nil {
		ctx.ServerError("GetWebhooksAdmin", err)
		return
	}

	def["Title"] = ctx.Tr("admin.defaulthooks")
	def["Description"] = ctx.Tr("admin.defaulthooks.desc", "https://docs.gitea.com/usage/webhooks")
	def["Webhooks"], err = webhook.GetDefaultWebhooks(ctx)
	def["BaseLink"] = setting.AppSubURL + "/-/admin/hooks"
	def["BaseLinkNew"] = setting.AppSubURL + "/-/admin/default-hooks"
	if err != nil {
		ctx.ServerError("GetWebhooksAdmin", err)
		return
	}

	ctx.Data["DefaultWebhooks"] = def
	ctx.Data["SystemWebhooks"] = sys

	ctx.HTML(http.StatusOK, tplAdminHooks)
}

// DeleteDefaultOrSystemWebhook handler to delete an admin-defined system or default webhook
func DeleteDefaultOrSystemWebhook(ctx *context.Context) {
	hook, err := webhook.GetWebhookByID(ctx, ctx.FormInt64("id"))
	if err != nil {
		ctx.Flash.Error("GetWebhookByID: " + err.Error())
	} else if err := slithub_audit.ChangeWebhook(ctx, slithub_audit.SystemWebhookKind(), hook, func(dbCtx std_context.Context) error { // slithub: BR-GOV-02-001
		return webhook.DeleteDefaultSystemWebhook(dbCtx, hook.ID) // slithub: BR-GOV-02-001
	}); err != nil { // slithub: BR-GOV-02-001
		log.Error("DeleteDefaultWebhook: %v", err) // slithub: BR-GOV-02-001
		ctx.Flash.Error(ctx.Tr("error.occurred"))  // slithub: BR-GOV-02-001
	} else {
		ctx.Flash.Success(ctx.Tr("repo.settings.webhook_deletion_success"))
	}

	ctx.JSONRedirect(setting.AppSubURL + "/-/admin/hooks")
}
