// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// ExpectedVersion is the slithub schema version this binary migrates to (contract S38 section 3).
func ExpectedVersion() int64 { return int64(len(migrationList)) }

// CurrentVersion reads the slithub schema version of the database (row 1 of slithub_version).
func CurrentVersion(ctx context.Context) (int64, error) {
	v := &Version{ID: 1}
	if _, err := db.GetEngine(ctx).Get(v); err != nil {
		return 0, err
	}
	return v.Version, nil
}
