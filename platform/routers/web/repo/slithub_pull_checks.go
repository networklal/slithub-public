// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-02-001

import (
	"net/http"

	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_pullview "gitea.dev/services/slithub/pullview"
)

const tplSlithubPullChecks templates.TplName = "slithub/repo/pull_checks"

// SlithubViewPullChecks shows the statuses reported for the head commit of a change request (BR-CR-02-001).
func SlithubViewPullChecks(ctx *context.Context) {
	ctx.Data["PageIsPullList"] = true
	ctx.Data["PageIsPullChecks"] = true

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
	if headCommitID == "" {
		ctx.NotFound(nil)
		return
	}
	ctx.Data["CommitStatuses"] = slithub_pullview.HeadStatuses(ctx, ctx.Doer, ctx.Repo.Repository, headCommitID)
	ctx.Data["SlithubMergeStatus"] = slithub_pullview.MergeStatus(ctx, ctx.Doer, issue.PullRequest) // slithub: BR-CR-02-001
	ctx.HTML(http.StatusOK, tplSlithubPullChecks)
}
