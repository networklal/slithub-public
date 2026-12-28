// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	slithub_signin "gitea.dev/services/slithub/signin"
)

// GetOrgTwoFactorRequirement tells whether the organization or an ancestor group requires two-factor
func GetOrgTwoFactorRequirement(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/two_factor_requirement organization orgGetTwoFactorRequirement
	// ---
	// summary: Get the effective two-factor requirement of an organization and the organizations that enforce it
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubTwoFactorRequirement"
	//   "404":
	//     "$ref": "#/responses/notFound"
	res, err := slithub_signin.OrgTwoFactorRequirement(ctx, ctx.Doer, ctx.Org.Organization.AsUser())
	if err != nil {
		signinError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}
