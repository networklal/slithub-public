// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func one() *int64 { v := int64(1); return &v }

func TestRunningSlotUnique(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, _ = db.GetEngine(ctx).Where("1=1").Delete(new(Run))
	a := &Run{Trigger: TriggerConsole, Status: StatusRunning, RunningSlot: one(), StartedUnix: 1, Snapshot: "20260101-000000"}
	require.NoError(t, Insert(ctx, a))
	assert.Error(t, Insert(ctx, &Run{Trigger: TriggerAPI, Status: StatusRunning, RunningSlot: one(), StartedUnix: 2}))
	// many NULL slots are allowed
	require.NoError(t, Insert(ctx, &Run{Trigger: TriggerAPI, Status: StatusSkipped, StartedUnix: 2}))
	require.NoError(t, Insert(ctx, &Run{Trigger: TriggerAPI, Status: StatusSkipped, StartedUnix: 3}))
	r, has, err := Running(ctx)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, a.ID, r.ID)
	a.Status = StatusSuccess
	require.NoError(t, Finish(ctx, a))
	_, has, err = Running(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	require.NoError(t, Insert(ctx, &Run{Trigger: TriggerAPI, Status: StatusRunning, RunningSlot: one(), StartedUnix: 4}))
	n, err := Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 4, n)
	list, err := List(ctx, 1, 2)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Greater(t, list[0].ID, list[1].ID)
	require.NoError(t, MarkRemoved(ctx, "20260101-000000", 9))
	got := &Run{ID: a.ID}
	_, err = db.GetEngine(ctx).Get(got)
	require.NoError(t, err)
	assert.EqualValues(t, 9, got.RemovedUnix)
}

func TestMarkInterrupted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, _ = db.GetEngine(ctx).Where("1=1").Delete(new(Run))
	require.NoError(t, Insert(ctx, &Run{Trigger: TriggerSchedule, Status: StatusRunning, RunningSlot: one(), StartedUnix: 1}))
	n, err := MarkInterrupted(ctx, 5)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	_, has, err := Running(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	list, err := List(ctx, 1, 10)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, list[0].Status)
	assert.Contains(t, list[0].Error, "interrupted")
	assert.Nil(t, list[0].RunningSlot)
}

func TestErasureClearsDoer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, _ = db.GetEngine(ctx).Where("1=1").Delete(new(Run))
	r := &Run{Trigger: TriggerConsole, Status: StatusSuccess, DoerID: 77, StartedUnix: 1}
	require.NoError(t, Insert(ctx, r))
	assert.Contains(t, erasure.CleanerNames(), "slithub_backup_run.doer_id")
	_, err := db.GetEngine(ctx).Exec("UPDATE slithub_backup_run SET doer_id = 0 WHERE doer_id = ?", 77) // what the actor cleaner runs
	require.NoError(t, err)
	got := &Run{ID: r.ID}
	_, err = db.GetEngine(ctx).Get(got)
	require.NoError(t, err)
	assert.Zero(t, got.DoerID)
}

func TestEngineHelpers(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	names, err := TableNames(t.Context())
	require.NoError(t, err)
	assert.Contains(t, names, "slithub_backup_run")
}

func TestFreeSlot(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, _ = db.GetEngine(ctx).Where("1=1").Delete(new(Run))
	a := &Run{Trigger: TriggerConsole, Status: StatusRunning, RunningSlot: one(), StartedUnix: 1}
	require.NoError(t, Insert(ctx, a))
	require.NoError(t, FreeSlot(ctx, a.ID, "finish: x"))
	_, has, err := Running(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	got := &Run{ID: a.ID}
	_, err = db.GetEngine(ctx).Get(got)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, got.Status)
	assert.Equal(t, "finish: x", got.Error)
	assert.Nil(t, got.RunningSlot)
}
