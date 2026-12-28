// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"sync"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScopeOf(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	s, err := ScopeOf(ctx, 0, 0)
	require.NoError(t, err)
	assert.Equal(t, registry.Scope{Kind: registry.ScopeInstance}, s)
	s, err = ScopeOf(ctx, 3, 0)
	require.NoError(t, err)
	assert.Equal(t, policy_model.OwnerScope(3), s)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	s, err = ScopeOf(ctx, 0, repo.ID)
	require.NoError(t, err)
	assert.Equal(t, policy_model.OwnerScope(repo.OwnerID), s)
	_, err = ScopeOf(ctx, 0, 999999)
	assert.Error(t, err)
}

func TestSecretsAllowed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	run := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRun{ID: 791})
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: run.RepoID, RuleName: "main"}))

	run.Ref = "refs/heads/main"
	assert.True(t, SecretsAllowed(ctx, run))
	run.Ref = "refs/pull/1/head"
	assert.False(t, SecretsAllowed(ctx, run))
	run.Ref = "refs/tags/v1"
	assert.False(t, SecretsAllowed(ctx, run))
	run.Ref = "refs/heads/feature"
	assert.False(t, SecretsAllowed(ctx, run))

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: run.RepoID, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true}})
	assert.True(t, SecretsAllowed(ctx, run))
}

func TestMarkStopped(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	now := timeutil.TimeStampNow()

	// fixture task 47 (job 192) runs since 2023: the job cutoff marks it with its task ID
	require.NoError(t, MarkStopped(ctx, now, registry.KeyActionsJobTimeoutMinutes))
	s, err := GetStop(ctx, 192)
	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, int64(47), s.TaskID)
	assert.Equal(t, registry.KeyActionsJobTimeoutMinutes, s.Rule)
	assert.True(t, IsStopped(ctx, 192))

	// existing row kept: first reason wins
	require.NoError(t, MarkJobs(ctx, []*actions_model.ActionRunJob{{ID: 192}}, RuleAbandonedJob))
	s, _ = GetStop(ctx, 192)
	assert.Equal(t, registry.KeyActionsJobTimeoutMinutes, s.Rule)

	// a job that never got a task carries task 0
	require.NoError(t, MarkJobs(ctx, []*actions_model.ActionRunJob{{ID: 900001}}, RuleAbandonedJob))
	s, _ = GetStop(ctx, 900001)
	require.NotNil(t, s)
	assert.Equal(t, int64(0), s.TaskID)
	assert.Equal(t, RuleAbandonedJob, s.Rule)

	// no row: not stopped
	s, err = GetStop(ctx, 900002)
	require.NoError(t, err)
	assert.Nil(t, s)
	assert.False(t, IsStopped(ctx, 900002))

	// run cutoff: a running task of a run started 36 days ago is marked and returned; a young run is not
	old := &actions_model.ActionRun{RepoID: 4, OwnerID: 1, Index: 9001, Status: actions_model.StatusRunning, Started: timeutil.TimeStamp(time.Now().Add(-36 * 24 * time.Hour).Unix())}
	young := &actions_model.ActionRun{RepoID: 4, OwnerID: 1, Index: 9002, Status: actions_model.StatusRunning, Started: now}
	require.NoError(t, db.Insert(ctx, old))
	require.NoError(t, db.Insert(ctx, young))
	oldJob := &actions_model.ActionRunJob{RunID: old.ID, RepoID: 4, Status: actions_model.StatusRunning}
	youngJob := &actions_model.ActionRunJob{RunID: young.ID, RepoID: 4, Status: actions_model.StatusRunning}
	require.NoError(t, db.Insert(ctx, oldJob))
	require.NoError(t, db.Insert(ctx, youngJob))
	oldTask := &actions_model.ActionTask{JobID: oldJob.ID, RepoID: 4, Status: actions_model.StatusRunning, Started: now, TokenHash: "s10a"}
	youngTask := &actions_model.ActionTask{JobID: youngJob.ID, RepoID: 4, Status: actions_model.StatusRunning, Started: now, TokenHash: "s10b"}
	require.NoError(t, db.Insert(ctx, oldTask))
	require.NoError(t, db.Insert(ctx, youngTask))

	cutoff := timeutil.TimeStamp(time.Now().Add(-35 * 24 * time.Hour).Unix())
	tasks, err := MarkRunStops(ctx, cutoff, registry.KeyActionsRunTimeoutDays)
	require.NoError(t, err)
	ids := make([]int64, 0, len(tasks))
	for _, task := range tasks {
		ids = append(ids, task.ID)
	}
	assert.Contains(t, ids, oldTask.ID)
	assert.NotContains(t, ids, youngTask.ID)
	s, _ = GetStop(ctx, oldJob.ID)
	require.NotNil(t, s)
	assert.Equal(t, oldTask.ID, s.TaskID)
	assert.Equal(t, registry.KeyActionsRunTimeoutDays, s.Rule)
	assert.False(t, IsStopped(ctx, youngJob.ID))
}

func TestInsertStopDuplicate(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs row locks: build/slice.ps1 test-db -Pg (A-57)")
	}
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const jobID = 900101
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Go(func() { errs[i] = MarkJobs(ctx, []*actions_model.ActionRunJob{{ID: jobID}}, RuleAbandonedJob) })
	}
	wg.Wait()
	assert.NoError(t, errs[0])
	assert.NoError(t, errs[1])
	n, err := db.GetEngine(ctx).Where("job_id = ?", jobID).Count(new(TaskStop))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

// a queue ref never counts as protected, and only a queue event run gets secrets there (contract W18-CR05a, item 3)
func TestSecretsAllowedQueueRef(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	run := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRun{ID: 791})
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: run.RepoID, RuleName: "**"}))

	run.Ref, run.Event = "refs/heads/main", webhook_module.HookEventPush
	assert.True(t, SecretsAllowed(ctx, run))
	run.Ref, run.Event = "refs/heads/slithub-queue/pr-1/main", webhook_module.HookEventMergeQueue
	assert.False(t, SecretsAllowed(ctx, run))

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: run.RepoID, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true}})
	assert.True(t, SecretsAllowed(ctx, run))
	run.Event = webhook_module.HookEventType("workflow_dispatch")
	assert.False(t, SecretsAllowed(ctx, run))
}
