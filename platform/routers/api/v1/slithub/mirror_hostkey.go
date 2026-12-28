// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/convert"
	slithub_mirror "gitea.dev/services/slithub/mirror"
)

// AcceptMirrorHostKey accepts the detected host key of an SSH push mirror, or stores an entered one.
func AcceptMirrorHostKey(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/push_mirrors/{name}/host_key repository slithubAcceptMirrorHostKey
	// ---
	// summary: Accept or enter the SSH host key of a push mirror
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: name
	//   in: path
	//   description: remote name of the push mirror
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubMirrorHostKeyOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/PushMirror"
	//   "400":
	//     "$ref": "#/responses/error"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	repo := ctx.Repo.Repository
	if !slithub_mirror.Enabled(ctx, repo) {
		ctx.APIError(http.StatusBadRequest, "Mirror feature is disabled")
		return
	}
	pm, exist, err := db.Get[repo_model.PushMirror](ctx, repo_model.PushMirrorOptions{RepoID: repo.ID, RemoteName: ctx.PathParam("name")}.ToConds())
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	var row *slithub_mirror_model.MirrorSSH
	if exist {
		if row, err = slithub_mirror_model.Get(ctx, pm.ID); err != nil {
			ctx.APIErrorInternal(err)
			return
		}
	}
	if row == nil {
		ctx.APIErrorNotFound()
		return
	}
	form := web.GetForm[*api.SlithubMirrorHostKeyOption](ctx)
	switch {
	case (form.Fingerprint == "") == (form.HostKey == ""):
		ctx.APIError(http.StatusUnprocessableEntity, "body: rule required: give either fingerprint or host_key")
		return
	case form.HostKey != "":
		err = slithub_mirror.SetManual(ctx, repo, row, form.HostKey, ctx.Doer)
	default:
		err = slithub_mirror.Accept(ctx, repo, row, form.Fingerprint, ctx.Doer)
	}
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	res, err := convert.ToPushMirror(ctx, pm)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}
