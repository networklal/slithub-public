// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v7Erasure is a frozen copy of models/slithub/erasure.Request (C2 section 3).
type v7Erasure struct {
	ID                   int64  `xorm:"pk autoincr"`
	Kind                 string `xorm:"VARCHAR(16) NOT NULL"`
	SubjectType          string `xorm:"VARCHAR(16) NOT NULL"`
	UserID               int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	ServiceType          int    `xorm:"NOT NULL DEFAULT 0"`
	OriginalAuthorID     int64  `xorm:"NOT NULL DEFAULT 0"`
	OriginalHost         string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	DeleteContributions  bool   `xorm:"NOT NULL"`
	SelfService          bool   `xorm:"NOT NULL"`
	State                string `xorm:"VARCHAR(16) INDEX NOT NULL"`
	PriorProhibitLogin   bool   `xorm:"NOT NULL"`
	PriorIsActive        bool   `xorm:"NOT NULL"`
	PriorIsAdmin         bool   `xorm:"NOT NULL"`
	PriorIsRestricted    bool   `xorm:"NOT NULL"`
	PriorMaxRepoCreation int    `xorm:"NOT NULL"`
	RequestedBy          int64  `xorm:"NOT NULL"`
	RequestedUnix        int64  `xorm:"NOT NULL DEFAULT 0"`
	DueUnix              int64  `xorm:"NOT NULL DEFAULT 0"`
	StartedUnix          int64  `xorm:"NOT NULL DEFAULT 0"`
	CompletedUnix        int64  `xorm:"NOT NULL DEFAULT 0"`
	Failure              string `xorm:"TEXT"`
	Report               string `xorm:"TEXT"`
	RedactionDigest      string `xorm:"VARCHAR(64)"`
	EndEventID           int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v7Erasure) TableName() string { return "slithub_erasure" }

// v7AuditRedaction is a frozen copy of models/slithub/audit.Redaction.
type v7AuditRedaction struct {
	ErasureID    int64  `xorm:"pk"`
	Seq          int64  `xorm:"pk"`
	EventID      int64  `xorm:"INDEX NOT NULL"`
	RedactedHash string `xorm:"VARCHAR(64) NOT NULL"`
	PrevLink     string `xorm:"VARCHAR(64) NOT NULL"`
	Link         string `xorm:"VARCHAR(64) NOT NULL"`
}

func (v7AuditRedaction) TableName() string { return "slithub_audit_redaction" }

// v7ErasedEmail is a frozen copy of models/slithub/erasure.ErasedEmail.
type v7ErasedEmail struct {
	EmailEntry  string `xorm:"VARCHAR(64) pk"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v7ErasedEmail) TableName() string { return "slithub_erased_email" }

func v7CreateErasure(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v7Erasure), new(v7AuditRedaction), new(v7ErasedEmail))
}
