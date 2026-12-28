// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner // slithub: NFR-017

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/actions"
	"gitea.dev/modules/slithub/registry"
	slithub_runner "gitea.dev/services/slithub/runner"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const logCapMarker = "log cut at 1 MiB (rule actions.max_log_size_mb)"

func logRows(n, size int) []*runnerv1.LogRow {
	rows := make([]*runnerv1.LogRow, n)
	for i := range rows {
		rows[i] = &runnerv1.LogRow{Time: timestamppb.Now(), Content: strings.Repeat("x", size)}
	}
	return rows
}

// freshLogTask resets the log fields of fixture task 47 (running, job 192: its mask inputs load) to an empty log.
func freshLogTask(t *testing.T, name string) (context.Context, *actions_model.ActionTask) {
	t.Helper()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
	task.LogFilename = fmt.Sprintf("x8-30/%s-%d.log", name, time.Now().UnixNano())
	task.LogSize, task.LogLength, task.LogIndexes, task.LogInStorage = 0, 0, nil, false
	require.NoError(t, actions_model.UpdateTask(t.Context(), task, "log_filename", "log_size", "log_length", "log_indexes", "log_in_storage"))
	ctx := context.WithValue(t.Context(), runnerCtxKey{}, &actions_model.ActionRunner{ID: task.RunnerID})
	return ctx, task
}

func updateLog(t *testing.T, ctx context.Context, taskID, index int64, rows []*runnerv1.LogRow, noMore bool) int64 {
	t.Helper()
	res, err := (&Service{}).UpdateLog(ctx, connect.NewRequest(&runnerv1.UpdateLogRequest{TaskId: taskID, Index: index, Rows: rows, NoMore: noMore}))
	require.NoError(t, err)
	return res.Msg.AckIndex
}

func TestUpdateLogStopsStoringPastCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxLogSizeMB, Value: int64(1)}})

	ctx, task := freshLogTask(t, "cap")
	assert.EqualValues(t, 17, updateLog(t, ctx, task.ID, 0, logRows(17, 63000), false))
	task = unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID})
	assert.EqualValues(t, 17, task.LogLength, "16 rows plus the marker")
	assert.EqualValues(t, 20, updateLog(t, ctx, task.ID, 17, logRows(3, 63000), false))
	task = unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID})
	assert.EqualValues(t, 17, task.LogLength)
	assert.EqualValues(t, 20, updateLog(t, ctx, task.ID, 20, nil, true))
	task = unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID})
	assert.True(t, task.LogInStorage)
	assert.EqualValues(t, 17, task.LogLength)
	assert.Len(t, task.LogIndexes, int(task.LogLength))
	assert.LessOrEqual(t, task.LogSize, int64(1024*1024))

	last, err := actions.ReadLogs(ctx, task.LogInStorage, task.LogFilename, task.LogIndexes[16], 5)
	require.NoError(t, err)
	require.Len(t, last, 1)
	assert.Equal(t, logCapMarker, last[0].Content)
	all, err := actions.ReadLogs(ctx, task.LogInStorage, task.LogFilename, 0, 100)
	require.NoError(t, err)
	assert.Len(t, all, 17)

	// a row longer than MaxLineSize is cut to it before it is counted
	ctx, task = freshLogTask(t, "long")
	assert.EqualValues(t, 15, updateLog(t, ctx, task.ID, 0, logRows(15, 63000), false))
	rows := append(logRows(1, 200000), logRows(2, 63000)...)
	assert.EqualValues(t, 18, updateLog(t, ctx, task.ID, 15, rows, false))
	task = unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID})
	assert.LessOrEqual(t, task.LogSize, int64(1024*1024))
	assert.Len(t, task.LogIndexes, int(task.LogLength))
	all, err = actions.ReadLogs(ctx, task.LogInStorage, task.LogFilename, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, int(task.LogLength))
	assert.Len(t, all[15].Content, actions.MaxLineSize)
	assert.Equal(t, logCapMarker, all[16].Content)
}

// TestUpdateLogMaskErrorHidesDetail checks that a mask-load error reaches the runner only as the fixed text (X9-03).
func TestUpdateLogMaskErrorHidesDetail(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, task := freshLogTask(t, "mask-error")
	jobID := task.JobID
	t.Cleanup(func() {
		task.JobID = jobID
		require.NoError(t, actions_model.UpdateTask(context.Background(), task, "job_id")) // t.Context() is done in Cleanup
	})
	task.JobID = 999999
	require.NoError(t, actions_model.UpdateTask(t.Context(), task, "job_id"))

	_, err := (&Service{}).UpdateLog(ctx, connect.NewRequest(&runnerv1.UpdateLogRequest{TaskId: task.ID, Index: 0, Rows: logRows(1, 10)}))
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	msg := status.Convert(err).Message()
	assert.Equal(t, slithub_runner.MaskUnavailableText, msg)
	assert.NotContains(t, msg, "load mask")
	assert.NotContains(t, msg, fmt.Sprint(task.ID))
}
