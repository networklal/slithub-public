// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package stream holds the audit stream receivers of contract C4 (BR-GOV-02-021).
package stream

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

func init() {
	db.RegisterModel(new(Receiver))
}

// Receiver is one row of slithub_audit_stream_receiver (C4 section 3).
type Receiver struct {
	ID              int64              `xorm:"pk autoincr"`
	OwnerID         int64              `xorm:"INDEX NOT NULL"` // 0 = instance, else the organization ID of the group
	URL             string             `xorm:"TEXT NOT NULL"`
	SecretEncrypted string             `xorm:"TEXT NOT NULL"`
	Actions         string             `xorm:"TEXT NOT NULL"` // JSON array, [] = all
	Active          bool               `xorm:"NOT NULL"`
	Paused          bool               `xorm:"NOT NULL"`
	CursorSeq       int64              `xorm:"NOT NULL"`
	FailCount       int                `xorm:"NOT NULL"`
	NextAttemptUnix int64              `xorm:"NOT NULL"`
	LastSuccessUnix int64              `xorm:"NOT NULL"`
	LastFailureUnix int64              `xorm:"NOT NULL"`
	LastStatusCode  int                `xorm:"NOT NULL"`
	LastError       string             `xorm:"TEXT NOT NULL"`
	DeliveredEvents int64              `xorm:"NOT NULL"`
	CreatedBy       int64              `xorm:"NOT NULL"`
	CreatedUnix     timeutil.TimeStamp `xorm:"NOT NULL"`
	UpdatedUnix     timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Receiver) TableName() string { return "slithub_audit_stream_receiver" }

// Insert stores a new receiver and stamps its times.
func Insert(ctx context.Context, r *Receiver) error {
	now := timeutil.TimeStampNow()
	r.CreatedUnix, r.UpdatedUnix = now, now
	return db.Insert(ctx, r)
}

// GetByID loads a receiver of the given owner; an unknown ID or another owner's gives util.ErrNotExist.
func GetByID(ctx context.Context, ownerID, id int64) (*Receiver, error) {
	r := &Receiver{}
	has, err := db.GetEngine(ctx).Where("id = ? AND owner_id = ?", id, ownerID).Get(r)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, util.ErrNotExist
	}
	return r, nil
}

// Load loads a receiver of any owner (the delivery worker); nil when it no longer exists.
func Load(ctx context.Context, id int64) (*Receiver, error) {
	r := &Receiver{}
	has, err := db.GetEngine(ctx).ID(id).Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

// List lists the receivers of one owner by ID.
func List(ctx context.Context, ownerID int64, opts db.ListOptions) ([]*Receiver, int64, error) {
	sess := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Asc("id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var list []*Receiver
	total, err := sess.FindAndCount(&list)
	return list, total, err
}

// CountByOwner counts the receivers of one owner.
func CountByOwner(ctx context.Context, ownerID int64) (int64, error) {
	return db.GetEngine(ctx).Where("owner_id = ?", ownerID).Count(new(Receiver))
}

// UpdateCols writes the named columns of r and its updated time, WHERE id = r.ID.
func UpdateCols(ctx context.Context, r *Receiver, cols ...string) error {
	r.UpdatedUnix = timeutil.TimeStampNow()
	_, err := db.GetEngine(ctx).ID(r.ID).Cols(append(cols, "updated_unix")...).Update(r)
	return err
}

// AdvanceCursor writes cols only while the cursor is still oldSeq; false means another writer moved it.
func AdvanceCursor(ctx context.Context, id, oldSeq int64, cols map[string]any) (bool, error) {
	cols["updated_unix"] = timeutil.TimeStampNow()
	n, err := db.GetEngine(ctx).Table(new(Receiver)).Where("id = ? AND cursor_seq = ?", id, oldSeq).Update(cols)
	return n > 0, err
}

// DeleteByID deletes one receiver.
func DeleteByID(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).Where("id = ?", id).Delete(new(Receiver))
	return err
}

// DueIDs lists the receivers that are active, not paused and due at nowUnix.
func DueIDs(ctx context.Context, nowUnix int64) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).Table(new(Receiver)).Where("active = ? AND paused = ? AND next_attempt_unix <= ?", true, false, nowUnix).Cols("id").Find(&ids)
}
