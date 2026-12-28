// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-021

import (
	"net/http"

	auth_model "gitea.dev/models/auth"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/optional"
	"gitea.dev/services/context"
	slithub_prfeed "gitea.dev/services/slithub/prfeed"
)

// SlithubPullsFeedRSS serves the change request list as RSS.
func SlithubPullsFeedRSS(ctx *context.Context) { slithubPullsFeed(ctx, false) }

// SlithubPullsFeedAtom serves the change request list as Atom.
func SlithubPullsFeedAtom(ctx *context.Context) { slithubPullsFeed(ctx, true) }

// slithubPullsFeed writes the first page of the list with the filters and sort of the request.
func slithubPullsFeed(ctx *context.Context, atom bool) {
	context.CheckRepoScopedToken(ctx, ctx.Repo.Repository, auth_model.Read)
	if ctx.Written() {
		return
	}
	milestoneID := ctx.FormInt64("milestone") // parses the form
	ctx.Req.Form.Del("page")
	prepareIssueFilterAndList(ctx, milestoneID, parseProjectIDsFromQuery(ctx), optional.Some(true))
	if ctx.Written() {
		return
	}
	if ctx.Data["IssueIndexerUnavailable"] == true { // a search that did not run is not an empty feed
		ctx.HTTPError(http.StatusServiceUnavailable)
		return
	}
	issues, _ := ctx.Data["Issues"].(issues_model.IssueList)
	feed := slithub_prfeed.PullsFeed(ctx, ctx.Repo.Repository, issues, ctx.Repo.Repository.HTMLURL(ctx)+"/pulls")

	contentType, write := "application/rss+xml;charset=utf-8", feed.WriteRss
	if atom {
		contentType, write = "application/atom+xml;charset=utf-8", feed.WriteAtom
	}
	ctx.Resp.Header().Set("Content-Type", contentType)
	if err := write(ctx.Resp); err != nil {
		ctx.ServerError("write feed", err)
	}
}
