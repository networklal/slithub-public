// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/modules/log"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
)

const tplShareGroups templates.TplName = "slithub/share/groups"

func sharesPage(ctx *context.Context, o slithub_invite.ShareObject, kind, link string) {
	ctx.Data["Title"] = ctx.Tr("slithub.share.page_title") // the main landmark is named by the title; it names no form field
	ctx.Data["SlithubShareKind"] = kind
	ctx.Data["SlithubShareLink"] = link
	ctx.Data["SlithubRoleOptions"] = predefinedOptions()
	shares, err := slithub_invite.ListShares(ctx, ctx.Doer, o)
	if err != nil {
		if flashRefusal(ctx, err, "slithub ListShares") {
			ctx.Redirect(ctx.Link + "/..")
		}
		return
	}
	ctx.Data["SlithubShares"] = shares
	ctx.HTML(http.StatusOK, tplShareGroups)
}

func sharesPost(ctx *context.Context, o slithub_invite.ShareObject, link string) {
	group, err := slithub_invite.FindGroup(ctx, ctx.Doer, ctx.FormString("group"))
	if err == nil {
		exp, e := slithub_invite.ParseExpiry(ctx.FormString("expires_at"))
		if err = e; err == nil {
			if _, err = slithub_invite.Share(ctx, ctx.Doer, o, group, ctx.FormString("max_role"), exp); err == nil {
				ctx.Flash.Success(ctx.Tr("slithub.share.done"))
			}
		}
	}
	if err != nil && !flashRefusal(ctx, err, "slithub Share") {
		return
	}
	ctx.Redirect(link)
}

func sharesDelete(ctx *context.Context, o slithub_invite.ShareObject, link string) {
	if err := slithub_invite.Unshare(ctx, ctx.Doer, o, ctx.FormInt64("group_id")); err != nil && !flashRefusal(ctx, err, "slithub Unshare") {
		return
	}
	ctx.Redirect(link)
}

func repoShareObject(ctx *context.Context) slithub_invite.ShareObject {
	return slithub_invite.ShareObject{Repo: ctx.Repo.Repository}
}

func orgShareObject(ctx *context.Context) slithub_invite.ShareObject {
	return slithub_invite.ShareObject{Group: ctx.Org.Organization}
}

// RepoShares renders the repository settings page "Share with groups" (BR-ORG-02-027).
func RepoShares(ctx *context.Context) {
	ctx.Data["PageIsSettingsSlithubShares"] = true
	sharesPage(ctx, repoShareObject(ctx), "repo", ctx.Repo.RepoLink+"/settings/groups")
}

// RepoSharesPost shares the repository with a group.
func RepoSharesPost(ctx *context.Context) {
	sharesPost(ctx, repoShareObject(ctx), ctx.Repo.RepoLink+"/settings/groups")
}

// RepoSharesDelete removes a share of the repository.
func RepoSharesDelete(ctx *context.Context) {
	sharesDelete(ctx, repoShareObject(ctx), ctx.Repo.RepoLink+"/settings/groups")
}

// OrgShares renders the organisation settings page "Groups" (BR-ORG-02-027).
func OrgShares(ctx *context.Context) {
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgShares"] = true
	sharesPage(ctx, orgShareObject(ctx), "org", ctx.Org.OrgLink+"/settings/groups")
}

// OrgSharesPost shares the group with another group.
func OrgSharesPost(ctx *context.Context) {
	sharesPost(ctx, orgShareObject(ctx), ctx.Org.OrgLink+"/settings/groups")
}

// OrgSharesDelete removes a share of the group.
func OrgSharesDelete(ctx *context.Context) {
	sharesDelete(ctx, orgShareObject(ctx), ctx.Org.OrgLink+"/settings/groups")
}

// SharePolicyData sets the "prevent sharing" state of the organisation settings page.
func SharePolicyData(ctx *context.Context) {
	on, err := slithub_share.PreventSharing(ctx, ctx.Org.Organization.ID)
	if err != nil {
		log.Error("slithub share policy: %v", err)
	}
	ctx.Data["SlithubPreventSharing"] = on
}

// SaveSharePolicy stores "prevent sharing" from the settings form; on a refusal it flashes, redirects and returns
// true; otherwise false so upstream saves.
func SaveSharePolicy(ctx *context.Context) bool {
	if _, ok := ctx.Req.Form["slithub_share_policy"]; !ok {
		return false // a post without the section changes nothing
	}
	if _, err := slithub_invite.SetPreventSharing(ctx, ctx.Doer, ctx.Org.Organization, ctx.FormBool("prevent_sharing")); err != nil {
		if flashRefusal(ctx, err, "slithub SetPreventSharing") {
			ctx.Redirect(ctx.Org.OrgLink + "/settings")
		}
		return true
	}
	return false
}
