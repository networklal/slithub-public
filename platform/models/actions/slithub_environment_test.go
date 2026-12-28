// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClaimEnvironmentGate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer func(g func(context.Context, *ActionRunJob) (bool, bool, error)) { SlithubEnvironmentGate = g }(SlithubEnvironmentGate)

	run := &ActionRun{RepoID: 4, OwnerID: 1, TriggerUserID: 1, Index: 9911, Ref: "refs/heads/main", Status: StatusWaiting}
	require.NoError(t, db.Insert(t.Context(), run))
	require.NoError(t, db.Insert(t.Context(), &repo_model.RepoUnit{RepoID: 4, Type: unit.TypeActions}))
	newJob := func(name string) *ActionRunJob {
		job := &ActionRunJob{
			RunID: run.ID, RepoID: 4, OwnerID: 1, Name: name, JobID: name, Attempt: 1, Status: StatusWaiting, RunsOn: []string{"env-test"},
			WorkflowPayload: []byte("on: push\njobs:\n  " + name + ":\n    runs-on: env-test\n    steps:\n      - run: echo hi\n"),
		}
		require.NoError(t, db.Insert(t.Context(), job))
		return job
	}
	runner := &ActionRunner{UUID: "env-gate-runner", Name: "env-gate-runner", AgentLabels: []string{"env-test"}, RepoID: 4}
	runner.GenerateAndFillToken()
	require.NoError(t, db.Insert(t.Context(), runner))
	status := func(job *ActionRunJob) Status {
		return unittest.AssertExistsAndLoadBean(t, &ActionRunJob{ID: job.ID}).Status
	}

	first := newJob("first")
	SlithubEnvironmentGate = func(context.Context, *ActionRunJob) (bool, bool, error) { return true, false, nil }
	task, cancelled, err := CreateTaskForRunner(t.Context(), runner)
	require.NoError(t, err)
	assert.Nil(t, task)
	assert.Empty(t, cancelled)
	assert.Equal(t, StatusWaiting, status(first))

	// a failing statement rolls back only this job's claim
	second := newJob("second")
	SlithubEnvironmentGate = func(ctx context.Context, job *ActionRunJob) (bool, bool, error) {
		if job.ID != first.ID {
			return false, false, nil
		}
		_, err := db.GetEngine(ctx).Exec("SELECT * FROM slithub_no_such_table")
		return false, false, err
	}
	task, _, err = CreateTaskForRunner(t.Context(), runner)
	require.NoError(t, err)
	require.NotNil(t, task)
	assert.Equal(t, second.ID, task.JobID)
	assert.Equal(t, StatusWaiting, status(first))
	assert.Zero(t, unittest.AssertExistsAndLoadBean(t, &ActionRunJob{ID: first.ID}).TaskID)

	SlithubEnvironmentGate = func(context.Context, *ActionRunJob) (bool, bool, error) { return false, true, nil }
	task, cancelled, err = CreateTaskForRunner(t.Context(), runner)
	require.NoError(t, err)
	assert.Nil(t, task)
	require.Len(t, cancelled, 1)
	assert.Equal(t, first.ID, cancelled[0].ID)
	assert.Equal(t, StatusCancelled, status(first))

	third := newJob("third")
	SlithubEnvironmentGate = nil
	task, _, err = CreateTaskForRunner(t.Context(), runner)
	require.NoError(t, err)
	require.NotNil(t, task)
	assert.Equal(t, third.ID, task.JobID)
}
