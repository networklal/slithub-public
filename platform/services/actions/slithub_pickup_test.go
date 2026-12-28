// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-ORG-03-008

import (
	"context"
	"errors"
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPickUpReleasesTaskOnPolicyError (X15-16 (a)): a failed policy check at pick-up releases the claimed task, so
// the job returns to the waiting queue instead of being stranded in running.
func TestPickUpReleasesTaskOnPolicyError(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&slithubStopAtPickUp, func(context.Context, *actions_model.ActionTask) (bool, error) {
		return false, errors.New("policy read failed")
	})()
	// runner registration on and a cap above the running fixture tasks; PickTask itself no longer holds (TryPickTask does)
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: int64(64)},
	})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88

	run := &actions_model.ActionRun{
		Title: "pickup-run", RepoID: 1, OwnerID: 2, WorkflowID: "test.yaml",
		TriggerUserID: 2, Ref: "refs/heads/main",
		CommitSHA: "c2d72f548424103f01ee1dc02889c1e2bff816b0", Event: "push", TriggerEvent: "push",
		Status: actions_model.StatusWaiting,
	}
	require.NoError(t, db.Insert(t.Context(), run))
	job := &actions_model.ActionRunJob{
		RunID: run.ID, RepoID: run.RepoID, OwnerID: run.OwnerID, CommitSHA: run.CommitSHA,
		Name: "pickup-job", Attempt: 1, JobID: "pickup-job", Status: actions_model.StatusWaiting,
		RunsOn:          []string{"ubuntu-latest"},
		WorkflowPayload: []byte("on: push\njobs:\n  pickup-job:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"),
	}
	require.NoError(t, db.Insert(t.Context(), job))
	runner := &actions_model.ActionRunner{Name: "pickup-runner", AgentLabels: []string{"ubuntu-latest"}}
	runner.GenerateAndFillToken()
	require.NoError(t, db.Insert(t.Context(), runner))

	task, ok, err := PickTask(t.Context(), runner)
	require.ErrorContains(t, err, "policy read failed")
	assert.Nil(t, task)
	assert.False(t, ok)
	released := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: job.ID})
	assert.Equal(t, actions_model.StatusWaiting, released.Status)
	assert.Zero(t, released.TaskID)
	unittest.AssertNotExistsBean(t, &actions_model.ActionTask{JobID: job.ID})
}
