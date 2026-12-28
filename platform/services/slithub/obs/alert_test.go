// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	backup_model "gitea.dev/models/slithub/backup"
	obs_model "gitea.dev/models/slithub/obs"
	system_model "gitea.dev/models/system"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/translation"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setEntries(t *testing.T, kv map[string]any) {
	var vs []registry.Value
	for k, v := range kv {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: k, Value: v})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func firing(t *testing.T, rule string) []*obs_model.Alert {
	var rows []*obs_model.Alert
	require.NoError(t, db.GetEngine(t.Context()).Where("rule = ? AND state = ?", rule, obs_model.StateFiring).Find(&rows))
	return rows
}

// TestAlertLifecycle: baseline, fire, repeat, resolve, one firing row, audit events and a notice per transition;
// the mailer switch is off, so no mail is queued (C5 4.5).
func TestAlertLifecycle(t *testing.T) {
	prepare(t)
	setEntries(t, map[string]any{"alert.disk_free_min_mb": int64(100)})
	free := int64(50)
	ev := &evaluator{freeMiB: func() (int64, bool) { return free, true }}
	notices := func() int64 { n, _ := db.GetEngine(t.Context()).Count(new(system_model.Notice)); return n }
	n0 := notices()

	require.NoError(t, ev.tick(t.Context(), time.Now()))
	rows := firing(t, "disk_low")
	require.Len(t, rows, 1)
	assert.EqualValues(t, 100, rows[0].Threshold)
	require.NoError(t, ev.tick(t.Context(), time.Now()))
	assert.Len(t, firing(t, "disk_low"), 1, "holding again keeps one firing row")
	assert.Len(t, afters(t, ActionAlertFire), 1)

	free = 500
	require.NoError(t, ev.tick(t.Context(), time.Now()))
	assert.Empty(t, firing(t, "disk_low"))
	res := afters(t, ActionAlertResolve)
	require.Len(t, res, 1)
	assert.Equal(t, "disk_low", afterOf(t, res[0])["rule"])
	assert.Equal(t, n0+2, notices())
	hb, has, err := obs_model.GetCursor(t.Context(), obs_model.CursorHeartbeat)
	require.NoError(t, err)
	assert.True(t, has)
	assert.Positive(t, hb)
}

func TestQueueBacklog(t *testing.T) {
	prepare(t)
	setEntries(t, map[string]any{"alert.queue_items_max": int64(1)})
	q := queue.CreateSimpleQueue(t.Context(), "slithub_obs_test", func(items ...int) []int { return items })
	require.NotNil(t, q)
	for i := range 3 {
		require.NoError(t, q.Push(i))
	}
	ev := &evaluator{freeMiB: func() (int64, bool) { return 0, false }}
	require.NoError(t, ev.tick(t.Context(), time.Now()))
	rows := firing(t, "queue_backlog")
	require.Len(t, rows, 1)
	assert.GreaterOrEqual(t, rows[0].Value, int64(3))
}

func TestOutageDetected(t *testing.T) {
	prepare(t)
	ev := &evaluator{freeMiB: func() (int64, bool) { return 0, false }}
	now := time.Now()
	require.NoError(t, obs_model.SetCursor(t.Context(), obs_model.CursorHeartbeat, now.Add(-time.Hour).Unix()))
	ev.readHeartbeat(t.Context(), now)
	require.NoError(t, ev.tick(t.Context(), now))
	rows := firing(t, "outage_detected")
	require.Len(t, rows, 1)
	assert.GreaterOrEqual(t, rows[0].Value, int64(3600))
	require.NoError(t, ev.tick(t.Context(), now))
	assert.Empty(t, firing(t, "outage_detected"), "resolved at the next evaluation")

	ev.failedSpan = 600 // a run of failed evaluations (D28)
	require.NoError(t, ev.tick(t.Context(), now))
	assert.Len(t, firing(t, "outage_detected"), 1)
	require.NoError(t, ev.tick(t.Context(), now))
	assert.Empty(t, firing(t, "outage_detected"))
}

func TestListAlerts(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, obs_model.InsertAlert(t.Context(), &obs_model.Alert{Rule: "disk_low", State: obs_model.StateFiring}))
	require.NoError(t, obs_model.InsertAlert(t.Context(), &obs_model.Alert{Rule: "queue_backlog", State: obs_model.StateResolved}))
	_, _, err := ListAlerts(t.Context(), user, "", 1, 10)
	assert.ErrorIs(t, err, ErrNotFound)
	_, _, err = ListAlerts(t.Context(), admin, "nope", 1, 10)
	assert.ErrorIs(t, err, ErrInvalidState)
	rows, total, err := ListAlerts(t.Context(), admin, "", 1, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Equal(t, "queue_backlog", rows[0].Rule, "newest first")
	rows, total, err = ListAlerts(t.Context(), admin, obs_model.StateFiring, 1, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, "disk_low", rows[0].Rule)
}

func TestBackupOverdue(t *testing.T) {
	prepare(t)
	translation.InitLocales(t.Context())
	now := time.Now()
	ago := func(h int) int64 { return now.Add(-time.Duration(h) * time.Hour).Unix() }
	schedule := func(updated int64, maxHours int64) {
		rows := []registry.Value{{ScopeKind: registry.ScopeInstance, Key: "alert.backup_max_hours", Value: maxHours}}
		if updated != 0 {
			rows = append(rows, registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyBackupSchedule, Value: "0 3 * * *", UpdatedUnix: updated})
		}
		registry.Replace(rows)
	}
	defer registry.Replace(nil)
	ev := &evaluator{freeMiB: func() (int64, bool) { return 0, false }}
	run := func(trigger, status string, finished int64) {
		require.NoError(t, backup_model.Insert(t.Context(), &backup_model.Run{Trigger: trigger, Status: status, StartedUnix: finished, FinishedUnix: finished}))
	}
	check := func(name string, value int64, runs ...func()) {
		_, err := db.GetEngine(t.Context()).Where("id > 0").Delete(new(backup_model.Run))
		require.NoError(t, err)
		for _, r := range runs {
			r()
		}
		require.NoError(t, ev.tick(t.Context(), now))
		rows := firing(t, "backup_overdue")
		if value == 0 {
			assert.Empty(t, rows, name)
			return
		}
		require.Len(t, rows, 1, name)
		assert.Equal(t, value, rows[0].Value, name)
		assert.EqualValues(t, 26, rows[0].Threshold, name)
	}
	success := func(trigger string, h int) func() {
		return func() { run(trigger, backup_model.StatusSuccess, ago(h)) }
	}

	schedule(ago(27), 26)
	check("a schedule and no run", 27)
	assert.Contains(t, alertText(transition{kind: "fired", o: outcome{rule: "backup_overdue", value: 27, threshold: 26}}), "No nightly backup has succeeded within the allowed hours")
	check("a scheduled success now", 0, success(backup_model.TriggerSchedule, 0))
	schedule(ago(100), 26)
	check("newer failed and console runs do not count", 27, success(backup_model.TriggerSchedule, 27),
		func() { run(backup_model.TriggerSchedule, backup_model.StatusFailed, ago(1)) }, success(backup_model.TriggerConsole, 0))
	check("a command success now, with a schedule", 0, success(backup_model.TriggerSchedule, 27), success(backup_model.TriggerCommand, 0))
	schedule(ago(1), 26)
	check("a new schedule gets its time", 0)
	schedule(0, 26)
	check("no schedule and no command run", 0, success(backup_model.TriggerSchedule, 27))
	check("only a command success 27 hours ago", 27, success(backup_model.TriggerCommand, 27))
	check("a command success now resolves", 0, success(backup_model.TriggerCommand, 0))
	check("a command success 15 days ago is silent", 0, success(backup_model.TriggerCommand, 15*24))
	schedule(ago(100), 0)
	check("limit 0", 0)
}
