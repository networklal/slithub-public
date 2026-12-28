// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context

import slithub_role_model "gitea.dev/models/slithub/role" // slithub: BR-IAM-04-017

// IsUserSiteAdmin returns true if current user is a site admin
func (ctx *Context) IsUserSiteAdmin() bool {
	return ctx.IsSigned && ctx.Doer.IsAdmin && !slithub_role_model.BarredTarget(ctx, ctx.Doer, ctx.Org.Organization, ctx.Org.Team, ctx.Repo.Repository) // slithub: BR-IAM-04-017
}
