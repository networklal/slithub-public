// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// v10AuditStreamReceiver is a frozen copy of models/slithub/stream.Receiver (S9 contract section 3).
type v10AuditStreamReceiver struct {
	ID              int64              `xorm:"pk autoincr"`
	OwnerID         int64              `xorm:"INDEX NOT NULL"`
	URL             string             `xorm:"TEXT NOT NULL"`
	SecretEncrypted string             `xorm:"TEXT NOT NULL"`
	Actions         string             `xorm:"TEXT NOT NULL"`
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

func (v10AuditStreamReceiver) TableName() string { return "slithub_audit_stream_receiver" }

func v10CreateAuditStreamReceiver(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v10AuditStreamReceiver))
}
