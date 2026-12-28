// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

// OrgApprovalSettingsData loads the enforced approval and merge settings of a top-level group (contract W18-CR04b
// D11, BR-CR-04-023).
func OrgApprovalSettingsData(ctx *context.Context) {
	v, err := slithub_mergerule.OrgSettingsView(ctx, ctx.Doer, ctx.Org.Organization.AsUser())
	if err != nil {
		log.Error("slithub OrgSettingsView: %v", err) // the block is left out; the settings page answers once
	}
	ctx.Data["SlithubOrgApprovals"] = v
}

// SaveOrgApprovalSettings saves the block as part of the settings form. It returns true when it has answered; else the
// upstream save continues.
func SaveOrgApprovalSettings(ctx *context.Context) bool {
	_ = ctx.Req.ParseForm()
	_, err := slithub_mergerule.SaveOrgSettings(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.Req.PostForm)
	if err == nil {
		return false
	}
	if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) &&
		!errors.Is(err, util.ErrNotExist) && !errors.Is(err, util.ErrAlreadyExist) {
		ctx.ServerError("SaveOrgSettings", err)
		return true
	}
	ctx.Flash.Error(err.Error())
	ctx.Redirect(ctx.Org.OrgLink + "/settings")
	return true
}
