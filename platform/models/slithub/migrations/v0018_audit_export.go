// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v18AuditExport is a frozen copy of models/slithub/audit.Export (contract S16 section 3; the contract names it
// migration 18; built as 17 on its base and renumbered to 18 at merge, R4).
type v18AuditExport struct {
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

func (v18AuditExport) TableName() string { return "slithub_audit_export" }

func v18CreateAuditExport(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v18AuditExport))
}
