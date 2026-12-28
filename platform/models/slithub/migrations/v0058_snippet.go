// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/snippet.Snippet (contract W18-COLLAB03b D2).
type v58Snippet struct {
	ID          int64  `xorm:"pk autoincr"`
	Slug        string `xorm:"CHAR(32) UNIQUE NOT NULL"`
	OwnerID     int64  `xorm:"INDEX NOT NULL"`
	Title       string `xorm:"VARCHAR(255) NOT NULL"`
	Description string `xorm:"TEXT"`
	Visibility  string `xorm:"VARCHAR(16) NOT NULL"`
	WasListed   bool   `xorm:"NOT NULL DEFAULT false"`
	ForkID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"created"`
	UpdatedUnix int64  `xorm:"updated"`
}

func (v58Snippet) TableName() string { return "slithub_snippet" }

func v58CreateSnippet(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v58Snippet))
}
