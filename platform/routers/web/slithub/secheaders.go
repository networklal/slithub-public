// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"strconv"
	"strings"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_secheaders "gitea.dev/services/slithub/secheaders"
)

// SecurityHeadersForm is the security headers section of /-/admin/config/settings (BR-ADMIN-08-003).
type SecurityHeadersForm struct {
	middleware.FormDefaultValidator
	ReferrerPolicy        string `form:"referrer_policy" binding:"MaxSize(40)"`
	HstsMaxAgeSeconds     string `form:"hsts_max_age_seconds" binding:"MaxSize(20)"`
	HstsIncludeSubdomains bool   `form:"hsts_include_subdomains"`
	TLSRedirect           bool   `form:"tls_redirect"`
}

// SecurityHeadersData fills the security headers section of the administrator settings page.
func SecurityHeadersData(ctx *context.Context) {
	ctx.Data["SlithubHeaders"] = slithub_secheaders.CurrentSettings()
	ctx.Data["SlithubReferrerPolicies"] = registry.ReferrerPolicies
}

// SecurityHeadersPost saves the security headers section (POST /-/admin/config/settings/headers).
func SecurityHeadersPost(ctx *context.Context) {
	form := web.GetForm[*SecurityHeadersForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	maxAge, err := strconv.ParseInt(strings.TrimSpace(form.HstsMaxAgeSeconds), 10, 64)
	if err != nil {
		ctx.Flash.Error(ctx.Tr("slithub.headers.invalid", registry.KeyHstsMaxAgeSeconds+": rule type: a whole number is required"))
		ctx.Redirect(back)
		return
	}
	in := slithub_secheaders.Settings{
		ReferrerPolicy: form.ReferrerPolicy, HstsMaxAgeSeconds: maxAge,
		HstsIncludeSubdomains: form.HstsIncludeSubdomains, TLSRedirect: form.TLSRedirect,
	}
	if err := slithub_secheaders.SaveSettings(ctx, ctx.Doer, in); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) {
			ctx.Flash.Error(ctx.Tr("slithub.headers.invalid", err.Error()))
			ctx.Redirect(back)
			return
		}
		ctx.ServerError("slithub SaveSettings", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.headers.saved"))
	ctx.Redirect(back)
}
