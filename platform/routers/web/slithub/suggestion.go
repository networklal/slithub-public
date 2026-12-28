// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/services/context"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
	slithub_suggestion "gitea.dev/services/slithub/suggestion"
)

// refuseHeadOwner applies the SSO and IP gates of the head repository's owner: RepoAssignment checked the base
// owner only (contract W18-CR03a A-414 item 12).
func refuseHeadOwner(ctx *context.Context, pr *issues_model.PullRequest) *slithub_ssoenforce.Refusal {
	if pr.HeadRepo == nil || pr.HeadRepo.OwnerID == ctx.Repo.Repository.OwnerID {
		return nil
	}
	return slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{
		Data: ctx.Data, Session: ctx.Session, Doer: ctx.Doer, OwnerID: pr.HeadRepo.OwnerID,
		Path: ctx.Req.URL.Path, Conceal: true, Repo: pr.HeadRepo,
	})
}

// PullSuggestion applies, rejects or reopens the suggestion of a review comment (BR-CR-03-005).
func PullSuggestion(ctx *context.Context) {
	issue, err := issues_model.GetIssueByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		ctx.NotFoundOrServerError("GetIssueByIndex", issues_model.IsErrIssueNotExist, err)
		return
	}
	if !issue.IsPull {
		ctx.NotFound(nil)
		return
	}
	issue.Repo = ctx.Repo.Repository
	if err := issue.LoadPullRequest(ctx); err != nil {
		ctx.ServerError("LoadPullRequest", err)
		return
	}
	if err := issue.PullRequest.LoadHeadRepo(ctx); err != nil {
		ctx.ServerError("LoadHeadRepo", err)
		return
	}
	if r := refuseHeadOwner(ctx, issue.PullRequest); r != nil {
		ctx.JSON(r.Code, map[string]any{"errorMessage": r.Message})
		return
	}

	id := ctx.PathParamInt64("comment_id")
	switch ctx.PathParam("action") {
	case "apply":
		message := ctx.FormString("message")
		var version *int
		if values, sent := ctx.Req.Form["content_version"]; sent {
			v, convErr := strconv.Atoi(values[0])
			if convErr != nil {
				ctx.JSONError(ctx.Tr("slithub.suggestion.none"))
				return
			}
			version = &v
		}
		err = slithub_suggestion.Apply(ctx, ctx.Doer, issue, id, message, version)
	case "reject":
		err = slithub_suggestion.Reject(ctx, ctx.Doer, issue, id)
	default:
		err = slithub_suggestion.Reopen(ctx, ctx.Doer, issue, id)
	}
	var refusal *slithub_suggestion.Refusal
	switch {
	case err == nil:
		ctx.JSONRedirect(issue.Link() + "/files#issuecomment-" + strconv.FormatInt(id, 10))
	case !errors.As(err, &refusal):
		ctx.ServerError("suggestion", err)
	case refusal.Status == http.StatusNotFound:
		ctx.NotFound(nil)
	default:
		ctx.JSON(refusal.Status, map[string]any{"errorMessage": ctx.Locale.TrString(refusal.Key)})
	}
}
