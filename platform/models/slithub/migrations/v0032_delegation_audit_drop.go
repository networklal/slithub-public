// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/delegation and models/slithub/audit Drop (contract S40 section 3).
type v32DelegationGrant struct {
	ServiceAccountID int64 `xorm:"pk"`
	OrgID            int64 `xorm:"INDEX NOT NULL"`
	GrantedBy        int64 `xorm:"NOT NULL"`
	CreatedUnix      int64 `xorm:"NOT NULL"`
}

func (v32DelegationGrant) TableName() string { return "slithub_delegation_grant" }

type v32DelegationConsent struct {
	UserID      int64 `xorm:"pk"`
	OrgID       int64 `xorm:"pk"`
	CreatedUnix int64 `xorm:"NOT NULL"`
}

func (v32DelegationConsent) TableName() string { return "slithub_delegation_consent" }

type v32AuditDrop struct {
	EventID     int64  `xorm:"pk"`
	Seq         int64  `xorm:"INDEX NOT NULL"`
	Action      string `xorm:"VARCHAR(64) NOT NULL"`
	DroppedUnix int64  `xorm:"NOT NULL"`
}

func (v32AuditDrop) TableName() string { return "slithub_audit_drop" }

func v32CreateDelegationAuditDrop(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v32DelegationGrant), new(v32DelegationConsent), new(v32AuditDrop))
}
