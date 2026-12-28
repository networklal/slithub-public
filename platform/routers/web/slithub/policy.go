// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/db"
	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_policy "gitea.dev/services/slithub/policy"
)

const (
	tplGitHooks     templates.TplName = "slithub/admin/git_hooks"
	tplIntegrations templates.TplName = "slithub/admin/integrations"
)

// flashPolicyError flashes a service refusal: the rule message of a 422 or a 403, never another error text
// (A-22); false when err is nil, and a server error answer for anything else.
func flashPolicyError(ctx *context.Context, err error, redirect string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, util.ErrUnprocessableContent), errors.Is(err, util.ErrPermissionDenied):
		msg, _ := util.ErrorUnwrapForUser(err)
		ctx.Flash.Error(ctx.Tr("slithub.admin.git_hook_invalid", msg))
	case errors.Is(err, util.ErrNotExist):
		ctx.Flash.Error(ctx.Tr("slithub.admin.git_hook_invalid", ctx.Locale.TrString("error.not_found")))
	default:
		ctx.ServerError("slithub policy", err)
		return true
	}
	ctx.Redirect(redirect)
	return true
}

// GitHooks shows the global Git hooks and the form that saves one (BR-ADMIN-03-011).
func GitHooks(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.admin.git_hooks")
	ctx.Data["PageIsAdminSlithubGitHooks"] = true
	hooks, _, err := slithub_policy.ListGitHooks(ctx, ctx.Doer, db.ListOptions{})
	if err != nil {
		ctx.ServerError("ListGitHooks", err)
		return
	}
	ctx.Data["Hooks"] = hooks
	ctx.Data["GitHooksDisabled"] = setting.DisableGitHooks
	ctx.Data["HookTypes"] = policy_model.HookTypes
	ctx.Data["NameMaxLen"] = registry.Int(registry.KeyHooksNameMaxLength, registry.Scope{Kind: registry.ScopeInstance})
	ctx.Data["name"], ctx.Data["type"], ctx.Data["mode"] = "global", policy_model.HookPreReceive, policy_model.ModeEnforce
	ctx.HTML(http.StatusOK, tplGitHooks)
}

// GitHooksPost creates or replaces the global hook of the form's type and name.
func GitHooksPost(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/git-hooks"
	_, err := slithub_policy.PutGitHook(ctx, ctx.Doer, ctx.FormString("type"), ctx.FormString("name"), ctx.FormString("content"), ctx.FormString("mode"))
	if flashPolicyError(ctx, err, link) {
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.admin.git_hook_saved"))
	ctx.Redirect(link)
}

// GitHookDelete removes the global hook of the form's type and name.
func GitHookDelete(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/git-hooks"
	if flashPolicyError(ctx, slithub_policy.DeleteGitHook(ctx, ctx.Doer, ctx.FormString("type"), ctx.FormString("name")), link) {
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.admin.git_hook_deleted"))
	ctx.Redirect(link)
}

// Integrations shows the integration allowlist and the repositories with custom integration settings (BR-ADMIN-03-042).
func Integrations(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.admin.integrations_allowlist")
	ctx.Data["PageIsAdminSlithubIntegrations"] = true
	page := max(ctx.FormInt("page"), 1)
	filter := ctx.FormString("type")
	list, total, err := slithub_policy.ListCustomIntegrations(ctx, ctx.Doer, filter, db.ListOptions{Page: page, PageSize: setting.UI.Admin.RepoPagingNum})
	if errors.Is(err, util.ErrUnprocessableContent) {
		filter = ""
		list, total, err = slithub_policy.ListCustomIntegrations(ctx, ctx.Doer, filter, db.ListOptions{Page: page, PageSize: setting.UI.Admin.RepoPagingNum})
	}
	if err != nil {
		ctx.ServerError("ListCustomIntegrations", err)
		return
	}
	ctx.Data["Custom"] = list
	ctx.Data["FilterType"] = filter
	ctx.Data["WebhookTypes"] = registry.WebhookTypes
	ctx.Data["AllowedTypes"] = slithub_policy.AllowedTypes()
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(setting.UI.Admin.RepoPagingNum).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplIntegrations)
}

// IntegrationsPost stores the integration allowlist through F3 (setting_set).
func IntegrationsPost(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/integrations"
	if flashPolicyError(ctx, slithub_policy.SetAllowedTypes(ctx, ctx.Doer, ctx.FormString("allowed_types")), link) {
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.admin.integrations_saved"))
	ctx.Redirect(link)
}
