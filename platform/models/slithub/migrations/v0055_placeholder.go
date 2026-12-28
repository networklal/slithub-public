// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of the models of models/slithub/placeholder (contract W18-MIG04a D2).
type v55Placeholder struct {
	ID                int64  `xorm:"pk autoincr"`
	UserID            int64  `xorm:"UNIQUE NOT NULL"`
	TopOrgID          int64  `xorm:"UNIQUE(source) NOT NULL"`
	SourceHost        string `xorm:"VARCHAR(512) UNIQUE(source) NOT NULL"`
	SourceUserID      int64  `xorm:"UNIQUE(source) NOT NULL"`
	SourceUsername    string `xorm:"VARCHAR(255) NOT NULL"`
	SourceDisplayName string `xorm:"VARCHAR(255) NOT NULL"`
	ImportType        string `xorm:"VARCHAR(32) NOT NULL"`
	CreatedUnix       int64  `xorm:"NOT NULL"`
}

func (v55Placeholder) TableName() string { return "slithub_placeholder" }

type v55Membership struct {
	ID            int64 `xorm:"pk autoincr"`
	PlaceholderID int64 `xorm:"UNIQUE(member) NOT NULL"`
	RepoID        int64 `xorm:"UNIQUE(member) NOT NULL"`
	AccessMode    int   `xorm:"NOT NULL"`
	CreatedUnix   int64 `xorm:"NOT NULL"`
}

func (v55Membership) TableName() string { return "slithub_placeholder_membership" }

type v55Reassignment struct {
	ID                int64   `xorm:"pk autoincr"`
	PlaceholderID     int64   `xorm:"INDEX NOT NULL"`
	TopOrgID          int64   `xorm:"INDEX NOT NULL"`
	SourceHost        string  `xorm:"VARCHAR(512) NOT NULL"`
	TargetID          int64   `xorm:"INDEX NOT NULL"`
	RequestedBy       int64   `xorm:"NOT NULL"`
	State             string  `xorm:"VARCHAR(16) NOT NULL"`
	Reported          bool    `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix       int64   `xorm:"NOT NULL"`
	UpdatedUnix       int64   `xorm:"NOT NULL"`
	ActivePlaceholder *int64  `xorm:"UNIQUE NULL"`
	ActiveTarget      *string `xorm:"VARCHAR(600) UNIQUE NULL"`
}

func (v55Reassignment) TableName() string { return "slithub_placeholder_reassignment" }

func v55CreatePlaceholder(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v55Placeholder), new(v55Membership), new(v55Reassignment))
}
