// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	actions_service "gitea.dev/services/actions"
	"gitea.dev/services/convert"
	slithub_runner "gitea.dev/services/slithub/runner"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var seq int64 = 9500

func ago(d time.Duration) timeutil.TimeStamp { return timeutil.TimeStamp(time.Now().Add(-d).Unix()) }

// runningTask plants a run started at runStarted with one running job and task started at taskStarted.
func runningTask(t *testing.T, runStarted, taskStarted timeutil.TimeStamp) (*actions_model.ActionRunJob, *actions_model.ActionTask) {
	t.Helper()
	ctx := t.Context()
	seq++
	run := &actions_model.ActionRun{RepoID: 4, OwnerID: 5, Index: seq, TriggerUserID: 1, Status: actions_model.StatusRunning, Started: runStarted, EventPayload: "{}"}
	require.NoError(t, db.Insert(ctx, run))
	job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 4, OwnerID: 5, JobID: "j", Name: "j", Status: actions_model.StatusRunning, Started: taskStarted}
	require.NoError(t, db.Insert(ctx, job))
	task := &actions_model.ActionTask{JobID: job.ID, RepoID: 4, OwnerID: 5, Status: actions_model.StatusRunning, Started: taskStarted, TokenHash: "s10-" + time.Now().Format("150405.000000000")}
	require.NoError(t, db.Insert(ctx, task))
	job.TaskID = task.ID
	_, err := db.GetEngine(ctx).ID(job.ID).Cols("task_id").Update(job)
	require.NoError(t, err)
	return job, task
}

func TestStopTasksLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsJobTimeoutMinutes, Value: int64(60)}})

	job, task := runningTask(t, ago(2*time.Hour), ago(2*time.Hour))
	require.NoError(t, actions_service.StopEndlessTasks(ctx))
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID}).Status)
	stop, err := slithub_runner_model.GetStop(ctx, job.ID)
	require.NoError(t, err)
	require.NotNil(t, stop)
	assert.Equal(t, registry.KeyActionsJobTimeoutMinutes, stop.Rule)
	assert.Equal(t, task.ID, stop.TaskID)

	// a zombie (no update for long, no limit row) keeps upstream failure
	zjob, ztask := runningTask(t, timeutil.TimeStampNow(), timeutil.TimeStampNow())
	_, err = db.GetEngine(ctx).ID(ztask.ID).NoAutoTime().Cols("updated").Update(&actions_model.ActionTask{Updated: ago(48 * time.Hour)})
	require.NoError(t, err)
	require.NoError(t, actions_service.StopZombieTasks(ctx))
	assert.Equal(t, actions_model.StatusFailure, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: ztask.ID}).Status)
	assert.False(t, slithub_runner_model.IsStopped(ctx, zjob.ID))
}

func TestStopLongRuns(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace(nil) // job timeout 360 minutes, run timeout 35 days

	job, task := runningTask(t, ago(36*24*time.Hour), timeutil.TimeStampNow())
	require.NoError(t, actions_service.StopEndlessTasks(ctx))
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID}).Status)
	stop, err := slithub_runner_model.GetStop(ctx, job.ID)
	require.NoError(t, err)
	require.NotNil(t, stop)
	assert.Equal(t, registry.KeyActionsRunTimeoutDays, stop.Rule)
}

func TestPrepareEndlessStopContinuesAfterError(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsJobTimeoutMinutes, Value: int64(60)}})

	job, _ := runningTask(t, ago(36*24*time.Hour), ago(2*time.Hour))
	stopTasks := func(context.Context, actions_model.FindTaskOptions) error { return errors.New("stop failed") }
	cutoff := slithub_runner.PrepareEndlessStop(ctx, stopTasks)
	assert.InDelta(t, int64(slithub_runner.JobTimeoutCutoff()), int64(cutoff), 1)
	assert.True(t, slithub_runner_model.IsStopped(ctx, job.ID))
}

func TestCleanupExpiredLogsRegistry(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	plant := func(stopped timeutil.TimeStamp) *actions_model.ActionTask {
		seq++
		task := &actions_model.ActionTask{JobID: 900000 + seq, RepoID: 4, Status: actions_model.StatusSuccess, Started: stopped, Stopped: stopped, LogFilename: "s10/none.log", TokenHash: "s10-log-" + time.Now().Format("150405.000000000")}
		require.NoError(t, db.Insert(ctx, task))
		return task
	}
	old := plant(ago(48 * time.Hour))
	fresh := plant(timeutil.TimeStampNow())

	registry.Replace(nil) // 0: kept with the run
	require.NoError(t, actions_service.CleanupExpiredLogs(ctx))
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: old.ID}).LogExpired)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsLogRetentionDays, Value: int64(1)}})
	require.NoError(t, actions_service.CleanupExpiredLogs(ctx))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: old.ID}).LogExpired)
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: fresh.ID}).LogExpired)
}

// expiredArtifact plants a confirmed artifact whose expiry has passed, with a stored object.
func expiredArtifact(t *testing.T) *actions_model.ActionArtifact {
	t.Helper()
	ctx := t.Context()
	seq++
	path := "s10/expired-" + time.Now().Format("150405.000000000") + ".zip"
	_, err := storage.ActionsArtifacts.Save(path, strings.NewReader("report"), 6)
	require.NoError(t, err)
	art := &actions_model.ActionArtifact{
		RunID: 791, RepoID: 4, OwnerID: 1, ArtifactName: "report", ArtifactPath: "report.txt", StoragePath: path,
		FileSize: 6, FileCompressedSize: 6, Status: actions_model.ArtifactStatusUploadConfirmed, ExpiredUnix: ago(time.Hour),
	}
	require.NoError(t, db.Insert(ctx, art))
	return art
}

func TestCleanupExpiredArtifacts(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	art := expiredArtifact(t)
	require.NoError(t, actions_service.CleanupArtifacts(ctx))
	got := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionArtifact{ID: art.ID})
	assert.Equal(t, actions_model.ArtifactStatusExpired, got.Status)
	_, err := storage.ActionsArtifacts.Stat(art.StoragePath)
	assert.Error(t, err, "storage object removed")
}

func TestExpiredArtifactShown(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	art := expiredArtifact(t)
	require.NoError(t, actions_service.CleanupArtifacts(ctx))
	got := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionArtifact{ID: art.ID})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	apiArt, err := convert.ToActionArtifact(repo, got)
	require.NoError(t, err)
	assert.True(t, apiArt.Expired)
}

func TestMaxJobsPerRun(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxJobsPerRun, Value: int64(2)}})
	content := []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: echo}]\n  b:\n    runs-on: x\n    steps: [{run: echo}]\n  c:\n    runs-on: x\n    steps: [{run: echo}]\n")
	seq++
	run := &actions_model.ActionRun{
		RepoID: 4, OwnerID: 5, WorkflowRepoID: 4, Index: seq, TriggerUserID: 1, WorkflowID: "many.yml",
		Ref: "refs/heads/master", CommitSHA: "c2d72f548424103f01ee1dc02889c1e2bff816b0", Event: "push", TriggerEvent: "push", EventPayload: "{}",
	}
	err := actions_service.PrepareRunAndInsert(ctx, content, run, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "workflow run exceeds the maximum of 2 jobs (rule actions.max_jobs_per_run)")
}

func TestCancelAbandonedBlocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	defer test.MockVariableValue(&setting.Actions.AbandonedJobTimeout, 24*time.Hour)()
	plant := func(updated timeutil.TimeStamp) *actions_model.ActionRunJob {
		seq++
		run := &actions_model.ActionRun{RepoID: 4, OwnerID: 5, Index: seq, TriggerUserID: 1, Status: actions_model.StatusBlocked, NeedApproval: true, EventPayload: "{}"}
		require.NoError(t, db.Insert(ctx, run))
		job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 4, OwnerID: 5, JobID: "j", Name: "j", Status: actions_model.StatusBlocked}
		require.NoError(t, db.Insert(ctx, job))
		_, err := db.GetEngine(ctx).ID(job.ID).NoAutoTime().Cols("updated").Update(&actions_model.ActionRunJob{Updated: updated})
		require.NoError(t, err)
		return job
	}
	old := plant(ago(25 * time.Hour))
	young := plant(ago(time.Hour))

	require.NoError(t, actions_service.CancelAbandonedJobs(ctx))
	got := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: old.ID})
	assert.Equal(t, actions_model.StatusCancelled, got.Status)
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRun{ID: got.RunID}).Status)
	stop, err := slithub_runner_model.GetStop(ctx, old.ID)
	require.NoError(t, err)
	require.NotNil(t, stop)
	assert.Equal(t, slithub_runner_model.RuleAbandonedJob, stop.Rule)
	assert.Equal(t, actions_model.StatusBlocked, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: young.ID}).Status)
	assert.False(t, slithub_runner_model.IsStopped(ctx, young.ID))
}
