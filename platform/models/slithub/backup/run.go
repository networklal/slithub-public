// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package backup stores the history of the built-in backup service (contract S38 section 3, BR-ADMIN-06-010).
package backup

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
)

// Triggers and statuses of a run (contract S38 section 3).
const (
	TriggerConsole  = "console"
	TriggerAPI      = "api"
	TriggerSchedule = "schedule"
	TriggerCommand  = "command"

	StatusRunning = "running"
	StatusSuccess = "success"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
)

// Run is a row of slithub_backup_run. RunningSlot is 1 while the run runs and NULL otherwise; its unique index
// allows one running row at a time across processes (D3).
type Run struct {
	ID             int64  `xorm:"pk autoincr"`
	Trigger        string `xorm:"VARCHAR(16) NOT NULL"`
	Status         string `xorm:"VARCHAR(16) NOT NULL"`
	RunningSlot    *int64 `xorm:"UNIQUE NULL"`
	DoerID         int64  `xorm:"NOT NULL DEFAULT 0"`
	StartedUnix    int64  `xorm:"NOT NULL INDEX"`
	FinishedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	Size           int64  `xorm:"NOT NULL DEFAULT 0"`
	Snapshot       string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	Error          string `xorm:"TEXT NOT NULL DEFAULT ''"`
	ManifestSHA256 string `xorm:"'manifest_sha256' VARCHAR(64) NOT NULL DEFAULT ''"`
	RemovedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (Run) TableName() string { return "slithub_backup_run" }

func init() {
	db.RegisterModel(new(Run))
	erasure.RegisterActorColumn("slithub_backup_run", "doer_id")
}

// Insert adds a row.
func Insert(ctx context.Context, r *Run) error {
	_, err := db.GetEngine(ctx).Insert(r)
	return err
}

// Running returns the running row, if any.
func Running(ctx context.Context) (*Run, bool, error) {
	r := &Run{}
	has, err := db.GetEngine(ctx).Where("running_slot = 1").Get(r)
	return r, has, err
}

// Finish stores the end of a run and frees the running slot.
func Finish(ctx context.Context, r *Run) error {
	r.RunningSlot = nil
	_, err := db.GetEngine(ctx).ID(r.ID).Cols("status", "running_slot", "finished_unix", "size", "snapshot", "error", "manifest_sha256").Update(r)
	return err
}

// FreeSlot sets a run failed with msg and frees the running slot, by id (X16f 4.6: the end write failed twice).
func FreeSlot(ctx context.Context, id int64, msg string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("status", "running_slot", "error").Update(&Run{Status: StatusFailed, Error: msg})
	return err
}

// SetSnapshot changes the snapshot name of a running row (a name taken in the same second).
func SetSnapshot(ctx context.Context, id int64, name string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("snapshot").Update(&Run{Snapshot: name})
	return err
}

// List returns one page of runs, newest first.
func List(ctx context.Context, page, size int) ([]*Run, error) {
	page = max(page, 1)
	rs := make([]*Run, 0, size)
	return rs, db.GetEngine(ctx).OrderBy("id DESC").Limit(size, (page-1)*size).Find(&rs)
}

// Count counts every run.
func Count(ctx context.Context) (int64, error) {
	return db.GetEngine(ctx).Count(new(Run))
}

// MarkRemoved records that retention removed the snapshot directory name.
func MarkRemoved(ctx context.Context, name string, now int64) error {
	_, err := db.GetEngine(ctx).Where("snapshot = ? AND removed_unix = 0", name).Cols("removed_unix").Update(&Run{RemovedUnix: now})
	return err
}

// MarkInterrupted sets every running row to failed (D15): called at web init, before any run of this process.
func MarkInterrupted(ctx context.Context, now int64) (int64, error) {
	return db.GetEngine(ctx).Where("status = ?", StatusRunning).Cols("status", "running_slot", "finished_unix", "error").
		Update(&Run{Status: StatusFailed, FinishedUnix: now, Error: "interrupted: the process stopped during the run"})
}

func lastSuccess(ctx context.Context, triggers ...string) (int64, error) {
	r := &Run{}
	_, err := db.GetEngine(ctx).Where("status = ?", StatusSuccess).In("trigger", triggers).Desc("id").Get(r)
	return r.FinishedUnix, err
}

// LastUnattended is the end of the newest successful run that nobody started by hand in the product (schedule or
// command), 0 without one.
func LastUnattended(ctx context.Context) (int64, error) {
	return lastSuccess(ctx, TriggerSchedule, TriggerCommand)
}

// LastCommand is the end of the newest successful run of `gitea backup`, 0 without one.
func LastCommand(ctx context.Context) (int64, error) {
	return lastSuccess(ctx, TriggerCommand)
}
