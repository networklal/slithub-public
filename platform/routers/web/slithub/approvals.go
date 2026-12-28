// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/url"

	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_approval "gitea.dev/services/slithub/approval"
)

// RepoApprovalSettingsPost saves the two approval switches of the branch-rule page (contract W18-CR04a D11,
// BR-CR-04-017 and BR-CR-04-020). The redirect target is fixed to the settings pages of the repository.
func RepoApprovalSettingsPost(ctx *context.Context) {
	_ = ctx.Req.ParseForm()
	back := ctx.Repo.RepoLink + "/settings/branches"
	if rule := ctx.FormString("rule_name"); rule != "" {
		back += "/edit?rule_name=" + url.QueryEscape(rule)
	}
	changed, err := slithub_approval.SaveSettings(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Req.PostForm)
	if err != nil {
		if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) &&
			!errors.Is(err, util.ErrNotExist) && !errors.Is(err, util.ErrInvalidArgument) && !errors.Is(err, util.ErrAlreadyExist) {
			ctx.ServerError("SaveSettings", err)
			return
		}
		ctx.Flash.Error(err.Error())
	} else if changed {
		ctx.Flash.Success(ctx.Tr("slithub.approval.settings_saved"))
	}
	ctx.Redirect(back)
}
