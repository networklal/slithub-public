// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"time"

	actions_model "gitea.dev/models/actions"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
)

// JobStopReason answers which limit stopped a job of the repository (BR-PLANS-06-010)
func JobStopReason(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/actions/jobs/{job_id}/stop_reason repository repoGetJobStopReason
	// ---
	// summary: Get the limit that stopped a workflow job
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
	//   description: name of the repository
	//   type: string
	//   required: true
	// - name: job_id
	//   in: path
	//   description: id of the job
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubStopReason"
	//   "404":
	//     "$ref": "#/responses/notFound"
	job, err := actions_model.GetRunJobByRepoAndID(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("job_id"))
	if errors.Is(err, util.ErrNotExist) {
		ctx.APIErrorNotFound()
		return
	} else if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	stop, err := slithub_runner_model.GetStop(ctx, job.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if stop == nil {
		ctx.APIError(http.StatusNotFound, "The job was not stopped by a limit.")
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubStopReason{Rule: stop.Rule, StoppedAt: time.Unix(stop.CreatedUnix, 0).UTC()})
}
