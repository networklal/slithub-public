// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	environment_model "gitea.dev/models/slithub/environment"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A deployment nobody reviews ends by the existing abandoned-job cleanup (RE-11).
func TestSlithubAbandonedPendingDeployment(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	env := &environment_model.Environment{RepoID: 1, Name: "production", LowerName: "production", RequireReviewers: true}
	require.NoError(t, db.Insert(t.Context(), env))
	run, attempt := createRunAttempt(t, 9300, "", actions_model.StatusWaiting)
	job := &actions_model.ActionRunJob{
		RunID: run.ID, RunAttemptID: attempt.ID, AttemptJobID: 1, RepoID: 1, OwnerID: 2, JobID: "d", Status: actions_model.StatusWaiting,
		WorkflowPayload: []byte("on: push\njobs:\n  d:\n    environment: production\n    runs-on: x\n    steps:\n      - run: echo\n"),
	}
	require.NoError(t, db.Insert(t.Context(), job))
	decision, _, err := environment_model.Decide(t.Context(), job)
	require.NoError(t, err)
	require.Equal(t, environment_model.Wait, decision)
	_, err = db.GetEngine(t.Context()).Exec("UPDATE action_run_job SET updated = 1 WHERE id = ?", job.ID)
	require.NoError(t, err)

	defer test.MockVariableValue(&EmitJobsIfReadyByRun, func(int64) error { return nil })()
	require.NoError(t, CancelAbandonedJobs(t.Context()))
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: job.ID}).Status)
}
