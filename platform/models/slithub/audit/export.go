// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"time"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/util"
)

// Export states (contract S16 section 3).
const (
	ExportQueued  = "queued"
	ExportRunning = "running"
	ExportDone    = "done"
	ExportFailed  = "failed"
)

// Export is one background audit export (BR-GOV-02-016).
type Export struct {
	ID           int64  `xorm:"pk autoincr"`
	RequesterID  int64  `xorm:"NOT NULL INDEX"`
	View         string `xorm:"VARCHAR(16) NOT NULL"`
	ScopeID      int64  `xorm:"NOT NULL"`
	Filter       string `xorm:"TEXT NOT NULL"`
	Format       string `xorm:"VARCHAR(8) NOT NULL"`
	Status       string `xorm:"VARCHAR(16) NOT NULL"`
	EventCount   int64  `xorm:"NOT NULL"`
	CreatedUnix  int64  `xorm:"NOT NULL INDEX"`
	FinishedUnix int64  `xorm:"NOT NULL"`
}

func (Export) TableName() string { return "slithub_audit_export" }

func init() {
	db.RegisterModel(new(Export))
	// X8-23, A-99: the requester becomes 0 at account deletion; Download then refuses everyone and the
	// retention sweep removes the row and its file as usual.
	erasure_model.RegisterActorColumn("slithub_audit_export", "requester_id")
}

// InsertExport stores a queued export.
func InsertExport(ctx context.Context, e *Export) error {
	e.Status = ExportQueued
	if e.CreatedUnix == 0 {
		e.CreatedUnix = time.Now().Unix()
	}
	return db.Insert(ctx, e)
}

// CountOpenExports counts the exports of requesterID that are queued or running (D-62).
func CountOpenExports(ctx context.Context, requesterID int64) (int64, error) {
	return db.GetEngine(ctx).Where("requester_id = ?", requesterID).In("status", ExportQueued, ExportRunning).Count(new(Export))
}

// GetExport returns the export or util.ErrNotExist.
func GetExport(ctx context.Context, id int64) (*Export, error) {
	e := new(Export)
	has, err := db.GetEngine(ctx).ID(id).Get(e)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, util.ErrNotExist
	}
	return e, nil
}

// ClaimExport marks a queued (or interrupted running) export as running; false when it is finished or gone.
func ClaimExport(ctx context.Context, id int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("id = ?", id).In("status", ExportQueued, ExportRunning).
		Cols("status").Update(&Export{Status: ExportRunning})
	return n > 0, err
}

// FinishExport sets the final status and count of an export.
func FinishExport(ctx context.Context, id int64, status string, count int64) error {
	_, err := db.GetEngine(ctx).Where("id = ?", id).Cols("status", "event_count", "finished_unix").
		Update(&Export{Status: status, EventCount: count, FinishedUnix: time.Now().Unix()})
	return err
}

// PendingExportIDs lists the exports still queued or running (requeued at start-up).
func PendingExportIDs(ctx context.Context) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).Table("slithub_audit_export").In("status", ExportQueued, ExportRunning).Cols("id").Find(&ids)
}

// DeleteExportsBefore deletes the exports created before cutoff and returns them, so the caller removes their files.
func DeleteExportsBefore(ctx context.Context, cutoff int64) ([]*Export, error) {
	var list []*Export
	if err := db.GetEngine(ctx).Where("created_unix < ?", cutoff).Find(&list); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, nil
	}
	_, err := db.GetEngine(ctx).Where("created_unix < ?", cutoff).Delete(new(Export))
	return list, err
}
