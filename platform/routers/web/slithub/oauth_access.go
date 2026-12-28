// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	shared_user "gitea.dev/routers/web/shared/user"
	"gitea.dev/services/context"
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval"
)

const (
	tplOrgOAuthAccess        templates.TplName = "slithub/org/oauth_access"
	tplOrgOAuthAccessRequest templates.TplName = "slithub/org/oauth_access_request"
	tplAdminOAuthApproval    templates.TplName = "slithub/admin/oauth_approval"
)

// OrgOAuthAccess renders /org/{org}/settings/oauth_access: the restriction form, then the queue (contract S42 4.1,
// 4.4, BR-IAM-05-015). The owner settings group already answers 404 to a non-owner.
func OrgOAuthAccess(ctx *context.Context) {
	org := ctx.Org.Organization.AsUser()
	queue, err := slithub_oauthapproval.Queue(ctx, ctx.Doer, org)
	if err != nil {
		if slithub_oauthapproval.IsNotExist(err) {
			ctx.NotFound(err)
		} else {
			ctx.ServerError("slithub oauth queue", err)
		}
		return
	}
	own, inherited, by := slithub_oauthapproval.RestrictionState(ctx, org)
	ctx.Data["Title"] = ctx.Tr("slithub.oauth_access.title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgOAuthAccess"] = true
	ctx.Data["SlithubRestricted"] = own || inherited
	ctx.Data["SlithubInherited"] = inherited
	ctx.Data["SlithubInheritedBy"] = by
	ctx.Data["SlithubOAuthQueue"] = queue
	ctx.HTML(http.StatusOK, tplOrgOAuthAccess)
}

// OrgOAuthAccessPost saves the restriction switch (contract S42 4.1).
func OrgOAuthAccessPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/settings/oauth_access"
	if err := slithub_oauthapproval.SetRestriction(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.FormBool("restricted")); err != nil {
		if !flashRefusal(ctx, err, "slithub SetRestriction") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.oauth_access.saved"))
	}
	ctx.Redirect(back)
}

// OrgOAuthAccessDecide approves, denies or revokes an application (contract S42 4.5).
func OrgOAuthAccessDecide(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/settings/oauth_access"
	err := slithub_oauthapproval.Decide(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.PathParamInt64("app_id"), ctx.PathParam("decision"))
	if err != nil {
		if !flashRefusal(ctx, err, "slithub Decide") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.oauth_access.decided"))
	}
	ctx.Redirect(back)
}

// OrgOAuthAccessRequest renders the member request form /org/{org}/oauth_access/request (contract S42 4.6).
func OrgOAuthAccessRequest(ctx *context.Context) {
	org := ctx.Org.Organization.AsUser()
	own, err := slithub_oauthapproval.OwnApplications(ctx, ctx.Doer, org)
	notMember := errors.Is(err, slithub_oauthapproval.ErrNotMember) // RequireMember also admits a site admin and an inherited owner (RX-17)
	if err != nil && !notMember {
		ctx.ServerError("slithub OwnApplications", err)
		return
	}
	if !notMember {
		apps, err := slithub_oauthapproval.RequestableApps(ctx, ctx.Doer, org)
		if err != nil {
			ctx.ServerError("slithub RequestableApps", err)
			return
		}
		ctx.Data["SlithubRequestableApps"] = apps
	}
	if _, err := shared_user.RenderUserOrgHeader(ctx); err != nil { // X16g H-01
		ctx.ServerError("RenderUserOrgHeader", err)
		return
	}
	restricted, inherited, _ := slithub_oauthapproval.RestrictionState(ctx, org)
	ctx.Data["Title"] = ctx.Tr("slithub.oauth_access.request_title")
	ctx.Data["PageIsSlithubOAuthAccessRequest"] = true
	ctx.Data["SlithubUnrestricted"] = !restricted && !inherited
	ctx.Data["SlithubNotMember"] = notMember
	ctx.Data["SlithubOwnApplications"] = own
	ctx.Data["SlithubSelectedApp"] = ctx.FormInt64("app_id")
	ctx.HTML(http.StatusOK, tplOrgOAuthAccessRequest)
}

// OrgOAuthAccessRequestPost files the request of the member.
func OrgOAuthAccessRequestPost(ctx *context.Context) {
	back := ctx.Org.OrgLink + "/oauth_access/request"
	auto, err := slithub_oauthapproval.RequestApproval(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.FormInt64("app_id"), ctx.FormString("reason"))
	switch {
	case err != nil:
		if !flashRefusal(ctx, err, "slithub RequestApproval") {
			return
		}
	case auto:
		ctx.Flash.Success(ctx.Tr("slithub.oauth_access.auto_approved"))
	default:
		ctx.Flash.Success(ctx.Tr("slithub.oauth_access.requested"))
	}
	ctx.Redirect(back)
}

// AdminOAuthApproval renders /-/admin/config/oauth_approval (contract S42 4.7, BR-IAM-06-026).
func AdminOAuthApproval(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.oauth_access.policy_title")
	ctx.Data["PageIsAdminConfig"] = true
	ctx.Data["PageIsAdminConfigSettings"] = true
	ctx.Data["SlithubAutoApprove"] = slithub_oauthapproval.AutoApprove()
	ctx.HTML(http.StatusOK, tplAdminOAuthApproval)
}

// AdminOAuthApprovalPost saves the instance approval policy.
func AdminOAuthApprovalPost(ctx *context.Context) {
	if err := slithub_oauthapproval.SetApprovalPolicy(ctx, ctx.Doer, ctx.FormBool("auto_approve")); err != nil {
		if !flashRefusal(ctx, err, "slithub SetApprovalPolicy") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.oauth_access.policy_saved"))
	}
	ctx.Redirect(setting.AppSubURL + "/-/admin/config/oauth_approval")
}
