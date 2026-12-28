// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"fmt"

	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
	"gitea.dev/services/slithub/ssoadmin"
)

func ssoRevokeKind(ctx *context.Context) string {
	if k := ctx.FormString("kind"); k != "" {
		return k
	}
	return ssoadmin.KindAll
}

func ssoRevoke(ctx *context.Context, opts ssoadmin.RevokeOptions, back string) {
	res, err := ssoadmin.RevokeAuthorizations(ctx, ctx.Doer, opts)
	if err != nil {
		ssoError(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.sso.revoke_done", res.Tokens, res.SSHKeys, res.Users))
	ctx.Redirect(back)
}

// AdminUserSSORevoke revokes the SSO authorizations of {userid}'s credentials at instance scope
// (POST /-/admin/users/{userid}/slithub/sso_revoke, BR-IAM-06-029).
func AdminUserSSORevoke(ctx *context.Context) {
	u := adminUser(ctx)
	if u == nil {
		return
	}
	back := fmt.Sprintf("%s/-/admin/users/%d", setting.AppSubURL, u.ID)
	ssoRevoke(ctx, ssoadmin.RevokeOptions{User: u.Name, Kind: ssoRevokeKind(ctx)}, back)
}

// AdminSSORevokeAll revokes the SSO authorizations of every user's credentials at instance scope
// (POST /-/admin/config/settings/sso_revoke, BR-IAM-06-029).
func AdminSSORevokeAll(ctx *context.Context) {
	ssoRevoke(ctx, ssoadmin.RevokeOptions{AllUsers: true, Kind: ssoRevokeKind(ctx)}, setting.AppSubURL+"/-/admin/config/settings")
}

// OrgSSORevoke revokes the SSO authorizations of one member's or every member's credentials for the organisation
// (POST /org/{org}/settings/sso/revoke, BR-IAM-06-029).
func OrgSSORevoke(ctx *context.Context) {
	ssoRevoke(ctx, ssoadmin.RevokeOptions{
		OwnerID: ctx.Org.Organization.ID, User: ctx.FormTrim("user"), AllUsers: ctx.FormBool("all_users"), Kind: ssoRevokeKind(ctx),
	}, ctx.Org.OrgLink+"/settings/sso")
}
