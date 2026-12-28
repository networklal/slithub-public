// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
)

// AdminTwoFactorOK returns false after answering 403 when the doer is an administrator without two-factor (F6 D6).
func AdminTwoFactorOK(ctx *context.APIContext) bool {
	need, err := slithub_auth.AdminNeedsTwoFactor(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorInternal(err)
		return false
	}
	if !need {
		return true
	}
	ctx.Resp.Header().Set("X-Slithub-Auth-Required", "two_factor")
	ctx.JSON(http.StatusForbidden, context.APIError{
		Message: "two-factor authentication is required for administrator routes: rule security.SLITHUB_ADMIN_REQUIRE_TWO_FACTOR",
		URL:     setting.AppURL + "user/settings/security",
	})
	return false
}

// RequireAdminTwoFactor guards the /api/v1/admin group (F6 D6, hook A1).
func RequireAdminTwoFactor(ctx *context.APIContext) {
	AdminTwoFactorOK(ctx)
}
