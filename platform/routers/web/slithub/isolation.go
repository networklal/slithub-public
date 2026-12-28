// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_cargoindex "gitea.dev/services/slithub/cargoindex"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// IsolationSettingsForm is the subdomain isolation switch of the configuration page (BR-ADMIN-08-011).
type IsolationSettingsForm struct {
	middleware.FormDefaultValidator
	On bool
}

// IsolationSettingsData sets what the isolation section of the configuration page shows.
func IsolationSettingsData(ctx *context.Context) {
	ctx.Data["SlithubIsolationOn"] = contenthost.On()
	if base := contenthost.Base(); base != nil {
		ctx.Data["SlithubContentBase"] = base.String()
	}
	if base := contenthost.RegistryBase(); base != nil {
		ctx.Data["SlithubRegistryBase"] = base.String()
	}
	if state, err := slithub_cargoindex.Last(ctx); err != nil {
		log.Error("slithub cargo index state: %v", err)
	} else if state.At > 0 {
		ctx.Data["SlithubCargo"] = state
	}
}

// IsolationSettingsPost saves the switch (POST /-/admin/config/settings/isolation); the setting service checks it.
func IsolationSettingsPost(ctx *context.Context) {
	form := web.GetForm[*IsolationSettingsForm](ctx)
	_, err := slithub_setting.Set(ctx, ctx.Doer, slithub_setting.ScopeInstance(), registry.KeySecuritySubdomainIsolation, form.On)
	switch {
	case err != nil:
		ctx.Flash.Error(ctx.Tr("slithub.isolation.refused", err.Error()))
	case form.On:
		ctx.Flash.Success(ctx.Tr("slithub.isolation.saved_on"))
	default:
		ctx.Flash.Success(ctx.Tr("slithub.isolation.saved_off"))
	}
	ctx.Redirect(setting.AppSubURL + "/-/admin/config/settings")
}
