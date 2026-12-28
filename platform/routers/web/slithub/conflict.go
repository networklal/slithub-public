// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/git"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_conflict "gitea.dev/services/slithub/conflict"
)

const tplPullConflicts templates.TplName = "slithub/repo/conflicts"

// conflictPostLimit bounds a plain (url-encoded) post: the most files at their largest, in base64 and form
// encoding. A multipart post is already parsed by the global Contexter; each file is bounded before decoding.
const conflictPostLimit = 8 << 20

func conflictPull(ctx *context.Context) *issues_model.PullRequest {
	pr, err := issues_model.GetPullRequestByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		if issues_model.IsErrPullRequestNotExist(err) {
			ctx.NotFound(nil)
		} else {
			ctx.ServerError("GetPullRequestByIndex", err)
		}
		return nil
	}
	if err := pr.Issue.LoadRepo(ctx); err != nil {
		ctx.ServerError("LoadRepo", err)
		return nil
	}
	return pr
}

// PullConflicts shows the resolver of a conflicting change request (BR-CR-05-025).
func PullConflicts(ctx *context.Context) {
	pr := conflictPull(ctx)
	if ctx.Written() {
		return
	}
	view, err := slithub_conflict.Load(ctx, ctx.Data, ctx.Session, ctx.Doer, pr)
	switch {
	case errors.Is(err, slithub_conflict.ErrNotAllowed):
		ctx.NotFound(nil)
	case errors.Is(err, slithub_conflict.ErrNotConflicted):
		ctx.Flash.Info(ctx.Tr("slithub.conflict.none"))
		ctx.Redirect(pr.Issue.Link())
	case err != nil:
		ctx.ServerError("slithub_conflict.Load", err)
	default:
		ctx.Data["Title"] = ctx.Tr("slithub.conflict.resolve")
		ctx.Data["PageIsPullList"] = true
		ctx.Data["Issue"] = pr.Issue
		ctx.Data["SlithubConflictView"] = view
		ctx.Data["SlithubConflictNewBranch"] = view.Mode == slithub_conflict.ModeNewBranch
		ctx.HTML(http.StatusOK, tplPullConflicts)
	}
}

// PullConflictsPost commits a resolution (BR-CR-05-025). The service holds every check.
func PullConflictsPost(ctx *context.Context) {
	pr := conflictPull(ctx)
	if ctx.Written() {
		return
	}
	ctx.Req.Body = http.MaxBytesReader(ctx.Resp, ctx.Req.Body, conflictPostLimit)
	// the page posts multipart/form-data, other clients may post a plain form
	if err := ctx.Req.ParseMultipartForm(context.ParseMultipartFormMaxMemory); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		ctx.JSONError(ctx.Tr("slithub.conflict.files"))
		return
	}
	form := ctx.Req.PostForm
	res, err := slithub_conflict.Resolve(ctx, ctx.Data, ctx.Session, ctx.Doer, pr, slithub_conflict.Submission{
		HeadCommitID: form.Get("head_commit_id"),
		BaseCommitID: form.Get("base_commit_id"),
		Paths:        form["path"],
		Contents:     form["content"],
	})
	if err != nil {
		conflictError(ctx, err)
		return
	}
	if res.Into == "" {
		ctx.Flash.Success(ctx.Tr("slithub.conflict.committed", res.Branch))
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.conflict.pushed_new_branch", res.Branch, res.Into))
	}
	ctx.JSONRedirect(res.Redirect)
}

func conflictError(ctx *context.Context, err error) {
	var tooLarge slithub_conflict.ErrTooLarge
	var markers slithub_conflict.ErrMarkers
	var rejected *git.ErrPushRejected
	switch {
	case errors.Is(err, slithub_conflict.ErrNotAllowed):
		ctx.NotFound(nil)
	case errors.Is(err, slithub_conflict.ErrNotConflicted):
		ctx.JSONError(ctx.Tr("slithub.conflict.none"))
	case errors.Is(err, slithub_conflict.ErrComplex):
		ctx.JSONError(ctx.Tr("slithub.conflict.complex"))
	case errors.Is(err, slithub_conflict.ErrStale):
		ctx.JSONError(ctx.Tr("slithub.conflict.stale"))
	case errors.Is(err, slithub_conflict.ErrFiles):
		ctx.JSONError(ctx.Tr("slithub.conflict.files"))
	case errors.As(err, &tooLarge):
		ctx.JSONError(ctx.Tr("slithub.conflict.too_large", tooLarge.Path))
	case errors.As(err, &markers):
		ctx.JSONError(ctx.Tr("slithub.conflict.markers", markers.Path))
	case errors.As(err, &rejected):
		ctx.JSONError(ctx.Tr("slithub.conflict.push_refused", rejected.Message))
	default:
		ctx.ServerError("slithub_conflict.Resolve", err)
	}
}
