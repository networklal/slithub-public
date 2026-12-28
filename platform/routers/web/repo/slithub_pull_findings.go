// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-02-001, BR-CR-02-019

import (
	"errors"
	"net/http"

	"gitea.dev/models/db"
	model "gitea.dev/models/slithub/scanfinding"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_pullview "gitea.dev/services/slithub/pullview"
	slithub_scanresult "gitea.dev/services/slithub/scanresult"
)

const tplSlithubPullFindings templates.TplName = "slithub/repo/pull_findings"

// SlithubViewPullFindings shows the scan findings of the head commit of a change request, or one of them.
func SlithubViewPullFindings(ctx *context.Context) {
	ctx.Data["PageIsPullList"] = true
	ctx.Data["PageIsPullFindings"] = true

	issue, ok := getPullInfo(ctx)
	if !ok {
		return
	}
	prViewInfo := newPullRequestViewInfo()
	prViewInfo.prepareViewInfo(ctx, issue)
	if ctx.Written() {
		return
	}
	headCommitID := prViewInfo.CompareInfo.HeadCommitID

	var findings []*model.Finding
	var err error
	if ctx.PathParam("id") != "" {
		var one *model.Finding
		one, err = slithub_scanresult.Get(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, headCommitID, ctx.PathParamInt64("id"))
		findings = []*model.Finding{one}
	} else {
		var total int64
		page := max(ctx.FormInt("page"), 1)
		findings, total, err = slithub_scanresult.List(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, headCommitID,
			db.ListOptions{Page: page, PageSize: setting.UI.IssuePagingNum})
		ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(setting.UI.IssuePagingNum).CurPage(page).Build()
	}
	if errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(nil)
		return
	} else if err != nil {
		ctx.ServerError("scanresult", err)
		return
	}
	ctx.Data["SlithubFindings"] = findings
	ctx.Data["SlithubMergeStatus"] = slithub_pullview.MergeStatus(ctx, ctx.Doer, issue.PullRequest) // slithub: BR-CR-02-001
	ctx.HTML(http.StatusOK, tplSlithubPullFindings)
}
