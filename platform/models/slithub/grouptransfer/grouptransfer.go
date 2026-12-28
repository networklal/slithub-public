// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package grouptransfer stores the queued group transfer jobs (contract S44 section 3, BR-ORG-01-034).
package grouptransfer

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

// Job statuses.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusDone      = "done"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// Statuses lists every status a job may hold.
var Statuses = []string{StatusQueued, StatusRunning, StatusDone, StatusFailed, StatusCancelled}

// Job is one requested parent change or conversion of a group.
type Job struct {
	ID          int64              `xorm:"pk autoincr"`
	OrgID       int64              `xorm:"NOT NULL INDEX"`
	DoerID      int64              `xorm:"NOT NULL"`
	OldParentID int64              `xorm:"NOT NULL"`
	NewParentID int64              `xorm:"NOT NULL"`
	NewName     string             `xorm:"VARCHAR(40) NOT NULL"`
	OldPath     string             `xorm:"VARCHAR(820) NOT NULL"`
	NewPath     string             `xorm:"VARCHAR(820) NOT NULL"`
	Status      string             `xorm:"VARCHAR(16) NOT NULL INDEX"`
	Step        int                `xorm:"NOT NULL"`
	Rule        string             `xorm:"VARCHAR(64)"`
	Message     string             `xorm:"TEXT"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	StartedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Job) TableName() string { return "slithub_group_transfer" }

func init() {
	db.RegisterModel(new(Job))
	erasure.RegisterCleaner("slithub_group_transfer", ClearDoer)
}

// Insert stores a new job; its times are set here.
func Insert(ctx context.Context, j *Job) error {
	now := timeutil.TimeStampNow()
	j.CreatedUnix, j.UpdatedUnix = now, now
	return db.Insert(ctx, j)
}

// Get returns the job id, or nil.
func Get(ctx context.Context, id int64) (*Job, error) {
	j := &Job{}
	has, err := db.GetEngine(ctx).ID(id).Get(j)
	if err != nil || !has {
		return nil, err
	}
	return j, nil
}

// ActiveFor returns the queued or running job of orgID, or nil.
func ActiveFor(ctx context.Context, orgID int64) (*Job, error) {
	j := &Job{}
	has, err := db.GetEngine(ctx).Where("org_id = ?", orgID).In("status", StatusQueued, StatusRunning).Get(j)
	if err != nil || !has {
		return nil, err
	}
	return j, nil
}

// LastFor returns the job of orgID with the highest id, or nil (display only, BR-ORG-01-034 H-05).
func LastFor(ctx context.Context, orgID int64) (*Job, error) {
	j := &Job{}
	has, err := db.GetEngine(ctx).Where("org_id = ?", orgID).OrderBy("id DESC").Get(j)
	if err != nil || !has {
		return nil, err
	}
	return j, nil
}

// List returns a page of the jobs with status (all when empty), newest first, and the total count.
func List(ctx context.Context, status string, opts db.ListOptions) ([]*Job, int64, error) {
	sess := func() db.Engine {
		if status == "" {
			return db.GetEngine(ctx)
		}
		return db.GetEngine(ctx).Where("status = ?", status)
	}
	total, err := sess().Count(new(Job))
	if err != nil {
		return nil, 0, err
	}
	s := sess().OrderBy("id DESC")
	if opts.PageSize > 0 {
		s = s.Limit(opts.PageSize, (max(opts.Page, 1)-1)*opts.PageSize)
	}
	jobs := make([]*Job, 0, opts.PageSize)
	return jobs, total, s.Find(&jobs)
}

// QueuedIDs lists the queued jobs, oldest first.
func QueuedIDs(ctx context.Context) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).Table("slithub_group_transfer").Where("status = ?", StatusQueued).OrderBy("id").Cols("id").Find(&ids)
}

// Claim sets a queued job running; true when this caller got it.
func Claim(ctx context.Context, id int64) (bool, error) {
	now := timeutil.TimeStampNow()
	n, err := db.GetEngine(ctx).Where("id = ? AND status = ?", id, StatusQueued).Cols("status", "started_unix", "updated_unix").
		NoAutoTime().Update(&Job{Status: StatusRunning, StartedUnix: now, UpdatedUnix: now})
	return n == 1, err
}

// SetStep records the last step done.
func SetStep(ctx context.Context, id int64, step int) error {
	_, err := db.GetEngine(ctx).Where("id = ?", id).Cols("step", "updated_unix").NoAutoTime().
		Update(&Job{Step: step, UpdatedUnix: timeutil.TimeStampNow()})
	return err
}

// Finish ends a job with status and, for a failure, the rule and message.
func Finish(ctx context.Context, id int64, status, rule, message string) error {
	_, err := db.GetEngine(ctx).Where("id = ?", id).Cols("status", "rule", "message", "updated_unix").NoAutoTime().
		Update(&Job{Status: status, Rule: rule, Message: message, UpdatedUnix: timeutil.TimeStampNow()})
	return err
}

// CancelIdle cancels a queued job or a failed job that ran no step.
func CancelIdle(ctx context.Context, id int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("id = ? AND (status = ? OR (status = ? AND step = ?))", id, StatusQueued, StatusFailed, 0).
		Cols("status", "updated_unix").NoAutoTime().
		Update(&Job{Status: StatusCancelled, UpdatedUnix: timeutil.TimeStampNow()})
	return n == 1, err
}

// Requeue sets a failed job queued again for doerID, keeping its step.
func Requeue(ctx context.Context, id, doerID int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("id = ? AND status = ?", id, StatusFailed).
		Cols("status", "rule", "message", "doer_id", "updated_unix").NoAutoTime().
		Update(&Job{Status: StatusQueued, DoerID: doerID, UpdatedUnix: timeutil.TimeStampNow()})
	return n == 1, err
}

// FailStale sets jobs running since before `before` failed with rule stale; it returns how many.
func FailStale(ctx context.Context, before timeutil.TimeStamp) (int64, error) {
	return db.GetEngine(ctx).Where("status = ? AND started_unix < ?", StatusRunning, before).
		Cols("status", "rule", "message", "updated_unix").NoAutoTime().
		Update(&Job{Status: StatusFailed, Rule: "stale", Message: "transfer: rule stale: the run did not finish in time; retry it", UpdatedUnix: timeutil.TimeStampNow()})
}

// ClearDoer sets the requester of the jobs of an erased user to 0 (A-99).
func ClearDoer(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("doer_id = ?", userID).Cols("doer_id").NoAutoTime().Update(&Job{DoerID: 0})
}
