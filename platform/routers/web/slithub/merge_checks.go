// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_mergecheck "gitea.dev/services/slithub/mergecheck"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplOrgMergeChecks templates.TplName = "slithub/org/merge_checks"

// OrgMergeChecks renders /org/{org}/settings/merge_checks (contract W18-CR09 D8, BR-CR-09-001). The owner settings
// group already answers 404 to a non-owner.
func OrgMergeChecks(ctx *context.Context) {
	org := ctx.Org.Organization.AsUser()
	root := slithub_mergecheck.Root(org.ID)
	if root != org.ID {
		top, err := user_model.GetUserByID(ctx, root)
		if err != nil {
			ctx.ServerError("slithub merge checks root", err)
			return
		}
		ctx.Data["SlithubMergeCheckRootName"] = top.Name
	}
	required, skipped := slithub_mergecheck.PolicyOf(root)
	ctx.Data["Title"] = ctx.Tr("org.settings") // not the page name: it labels the main region, which p1 finds by label
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgMergeChecks"] = true
	ctx.Data["SlithubMergeCheckIsRoot"] = !grouptree.IsSubgroup(org.ID)
	ctx.Data["SlithubMergeCheckRequired"] = required
	ctx.Data["SlithubMergeCheckSkipped"] = skipped
	ctx.HTML(http.StatusOK, tplOrgMergeChecks)
}

// OrgMergeChecksPost saves the two values in one transaction.
func OrgMergeChecksPost(ctx *context.Context) {
	org := ctx.Org.Organization.AsUser()
	err := slithub_setting.SetManyAs(ctx, ctx.Doer, slithub_setting.ScopeOfOrg(org), map[string]any{
		registry.KeyMergePipelineRequired:      ctx.FormBool("required"),
		registry.KeyMergeSkippedPipelinePasses: ctx.FormBool("skipped"),
	}, nil)
	if err != nil {
		if !flashRefusal(ctx, err, "slithub merge checks") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.merge_check.saved"))
	}
	ctx.Redirect(ctx.Org.OrgLink + "/settings/merge_checks")
}
