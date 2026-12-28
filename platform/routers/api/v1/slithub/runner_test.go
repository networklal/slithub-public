// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJobStopReason (BR-PLANS-06-010): a job of another repository is 404, a job no limit stopped is 404,
// a stopped job answers its rule with an RFC 3339 time.
func TestJobStopReason(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	call := func(repoID, jobID int64) (int, string) {
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/repos/x/y/actions/jobs/"+strconv.FormatInt(jobID, 10)+"/stop_reason")
		contexttest.LoadRepo(t, ctx, repoID)
		ctx.SetPathParam("job_id", strconv.FormatInt(jobID, 10))
		JobStopReason(ctx)
		return resp.Code, resp.Body.String()
	}
	job := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: 192})
	require.Equal(t, int64(4), job.RepoID)

	code, _ := call(1, job.ID)
	assert.Equal(t, http.StatusNotFound, code)
	code, body := call(4, job.ID)
	assert.Equal(t, http.StatusNotFound, code)
	assert.Contains(t, body, "The job was not stopped by a limit.")

	require.NoError(t, slithub_runner_model.MarkJobs(t.Context(), []*actions_model.ActionRunJob{job}, "actions.job_timeout_minutes"))
	code, body = call(4, job.ID)
	require.Equal(t, http.StatusOK, code)
	var got api.SlithubStopReason
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	assert.Equal(t, "actions.job_timeout_minutes", got.Rule)
	raw := map[string]string{}
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	_, err := time.Parse(time.RFC3339, raw["stopped_at"])
	assert.NoError(t, err)
	assert.Equal(t, time.UTC, got.StoppedAt.Location())
}
