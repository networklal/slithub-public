// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
)

// RequireExploreSignIn refuses an anonymous call to a cross-repository search route when the
// global-search setting ([service.explore] REQUIRE_SIGNIN_VIEW) is on (BR-SEARCH-05-003, RS-7).
// The all-search setting is already enforced for every anonymous request by the base middleware.
func RequireExploreSignIn(ctx *context.APIContext) {
	if setting.Service.Explore.RequireSigninView && !ctx.IsSigned {
		ctx.APIError(http.StatusUnauthorized, "you must be signed in to search")
	}
}
