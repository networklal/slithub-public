// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/snippet.Finding (contract W18-COLLAB03c D2).
type v59SnippetFinding struct {
	ID          int64  `xorm:"pk autoincr"`
	SnippetID   int64  `xorm:"INDEX NOT NULL"`
	CommitSHA   string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Path        string `xorm:"TEXT"`
	Pattern     string `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	CreatedUnix int64  `xorm:"created"`
}

func (v59SnippetFinding) TableName() string { return "slithub_snippet_finding" }

func v59CreateSnippetFinding(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v59SnippetFinding))
}
