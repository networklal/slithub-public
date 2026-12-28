// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-ORG-03-008

import (
	"context"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	slithub_runner "gitea.dev/services/slithub/runner"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithubWaitingJob inserts a waiting run with one job and a runner that can take it.
func slithubWaitingJob(t *testing.T) (*actions_model.ActionRun, *actions_model.ActionRunner) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: int64(64)},
	})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88
	run := &actions_model.ActionRun{
		Title: "x21c-run", RepoID: 1, OwnerID: 2, WorkflowID: "test.yaml",
		TriggerUserID: 2, Ref: "refs/heads/main",
		CommitSHA: "c2d72f548424103f01ee1dc02889c1e2bff816b0", Event: "push", TriggerEvent: "push",
		Status: actions_model.StatusWaiting,
	}
	require.NoError(t, db.Insert(t.Context(), run))
	job := &actions_model.ActionRunJob{
		RunID: run.ID, RepoID: run.RepoID, OwnerID: run.OwnerID, CommitSHA: run.CommitSHA,
		Name: "x21c-job", Attempt: 1, JobID: "x21c-job", Status: actions_model.StatusWaiting,
		RunsOn:          []string{"ubuntu-latest"},
		WorkflowPayload: []byte("on: push\njobs:\n  x21c-job:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"),
	}
	require.NoError(t, db.Insert(t.Context(), job))
	runner := &actions_model.ActionRunner{Name: "x21c-runner", AgentLabels: []string{"ubuntu-latest"}}
	runner.GenerateAndFillToken()
	require.NoError(t, db.Insert(t.Context(), runner))
	return run, runner
}

// TestSlithubPickUpCancelEmitsRun (A-423 finding 33): a job cancelled at pick-up is handed to the job emitter.
func TestSlithubPickUpCancelEmitsRun(t *testing.T) {
	run, runner := slithubWaitingJob(t)
	defer test.MockVariableValue(&slithubStopAtPickUp, func(context.Context, *actions_model.ActionTask) (bool, error) {
		return true, nil
	})()
	var emitted []int64
	defer test.MockVariableValue(&EmitJobsIfReadyByRun, func(runID int64) error {
		emitted = append(emitted, runID)
		return nil
	})()

	task, ok, err := PickTask(t.Context(), runner)
	require.NoError(t, err)
	assert.Nil(t, task)
	assert.False(t, ok)
	assert.Contains(t, emitted, run.ID)
}

// TestSlithubPickLockFreedOnceTaskExists (A-423 finding 42): the pick lock is free while the payload and the
// notifications of the claimed task are still in progress.
func TestSlithubPickLockFreedOnceTaskExists(t *testing.T) {
	_, runner := slithubWaitingJob(t)
	free := false
	done := make(chan struct{})
	defer test.MockVariableValue(&slithubStopAtPickUp, func(ctx context.Context, _ *actions_model.ActionTask) (bool, error) {
		go func() {
			defer close(done)
			if release, hold := slithub_runner.HoldPick(context.WithoutCancel(ctx), &actions_model.ActionRunner{}); !hold {
				release()
			}
		}()
		select {
		case <-done:
			free = true
		case <-time.After(5 * time.Second):
		}
		return false, nil
	})()

	_, ok, _, err := TryPickTask(t.Context(), runner)
	require.NoError(t, err)
	<-done // never leave the goroutine behind
	assert.True(t, ok)
	assert.True(t, free, "another runner waited on the pick lock")
}
