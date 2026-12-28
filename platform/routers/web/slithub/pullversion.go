// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_pullversion "gitea.dev/services/slithub/pullversion"
)

// PullVersionCompare redirects to the diff between the heads of two versions of a change request (BR-CR-02-012).
// An unknown or missing number answers 404.
func PullVersionCompare(ctx *context.Context) {
	pr, err := issues_model.GetPullRequestByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		if issues_model.IsErrPullRequestNotExist(err) {
			ctx.NotFound(nil)
		} else {
			ctx.ServerError("GetPullRequestByIndex", err)
		}
		return
	}
	before, after, err := slithub_pullversion.CompareRange(ctx, pr, ctx.FormInt("from"), ctx.FormInt("to"))
	if err != nil {
		if errors.Is(err, util.ErrNotExist) {
			ctx.NotFound(nil)
		} else {
			ctx.ServerError("CompareRange", err)
		}
		return
	}
	ctx.Redirect(ctx.Repo.RepoLink+"/pulls/"+strconv.FormatInt(pr.Index, 10)+"/files/"+before+".."+after, http.StatusSeeOther)
}
