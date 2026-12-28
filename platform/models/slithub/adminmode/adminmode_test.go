// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminmode

import (
	"sync"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionLifetimeBoundary(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	assert.True(t, IsOpen(now.Add(-(5*time.Hour+59*time.Minute)).Unix(), now))
	assert.False(t, IsOpen(now.Add(-6*time.Hour).Unix(), now))
}

func TestOpenSessionReplacesAndPrunes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	now := time.Now()
	require.NoError(t, OpenSession(ctx, 2, 10, now.Add(-7*time.Hour)))
	require.NoError(t, OpenSession(ctx, 2, 11, now.Add(-time.Hour)))
	require.NoError(t, OpenSession(ctx, 2, 11, now)) // replaces the row of session 11, prunes session 10
	_, has, err := SessionStart(ctx, 2, 10)
	require.NoError(t, err)
	assert.False(t, has)
	started, has, err := SessionStart(ctx, 2, 11)
	require.NoError(t, err)
	assert.True(t, has)
	assert.Equal(t, now.Unix(), started)
	n, err := db.GetEngine(ctx).Where("user_id = ?", 2).Count(new(AdminSession))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	require.NoError(t, DeleteSessions(ctx, 2))
}

func TestErasureCleansRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, SetBlockMessageRow(ctx, 4, 1, "contact the help desk"))
	require.NoError(t, SetBlockMessageRow(ctx, 5, 4, "set by user 4"))
	require.NoError(t, SetModeRow(ctx, 4, true))
	require.NoError(t, OpenSession(ctx, 4, 40, time.Now()))
	assert.Contains(t, erasure.CleanerNames(), "slithub_admin_mode")
	assert.Contains(t, erasure.CleanerNames(), "slithub_block_message.set_by")
	_, err := DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE slithub_block_message SET set_by = 0 WHERE set_by = ?", 4) // what the actor cleaner runs
	require.NoError(t, err)
	msg, err := GetBlockMessage(ctx, 4)
	require.NoError(t, err)
	assert.Empty(t, msg)
	on, err := ModeEnabled(ctx, 4)
	require.NoError(t, err)
	assert.False(t, on)
	_, has, err := SessionStart(ctx, 4, 40)
	require.NoError(t, err)
	assert.False(t, has)
	var row BlockMessage
	_, err = db.GetEngine(ctx).Where("user_id = ?", 5).Get(&row)
	require.NoError(t, err)
	assert.Zero(t, row.SetBy)
	require.NoError(t, SetBlockMessageRow(ctx, 5, 1, ""))
}

// TestOpenSessionConcurrentSameSession (X13 4.21): two openings of one session leave one row.
func TestOpenSessionConcurrentSameSession(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs a database with row locks (build/slice.ps1 test-db)")
	}
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(AdminSession))
	require.NoError(t, err)
	now := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = OpenSession(ctx, 1, 77, now)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	n, err := db.GetEngine(ctx).Where("session_id = ?", 77).Count(new(AdminSession))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "BR-IAM-06-018 one row per session")
}
