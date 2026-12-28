// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"time"

	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

// GetRateLimit reports the caller's rate-limit usage without spending any (S3 D7, BR-PLANS-06-005).
func GetRateLimit(ctx *context.APIContext) {
	// swagger:operation GET /rate_limit miscellaneous getRateLimit
	// ---
	// summary: Get the caller's rate-limit usage; the call itself is not counted
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRateLimitStatus"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	t := time.Now().UTC()
	out := &api.SlithubRateLimitStatus{Resources: []*api.SlithubRateLimit{}}
	for _, u := range slithub_ratelimit.Status(ctx) {
		out.Resources = append(out.Resources, &api.SlithubRateLimit{
			Name: u.Rule, Limit: u.Limit, Remaining: u.Remaining, Used: u.Used,
			Reset: t.Add(u.Reset).Truncate(time.Second), WindowSeconds: int64(u.Window / time.Second),
		})
	}
	ctx.JSON(http.StatusOK, out)
}
