// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package dbversion refuses a database server below the supported minimum (BR-ADMIN-04-026 #1).
package dbversion

import (
	"context"
	"fmt"

	"gitea.dev/models/db"
	db_install "gitea.dev/models/db/install"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
)

// minimum is the lowest supported PostgreSQL in server_version_num form. Not a setting: no operator tunes
// it. A variable only so that a test can raise it.
var minimum = 170000

// Check returns an error when PostgreSQL is below the minimum. An installed instance starts and only warns, so that
// an upgrade does not take it down.
func Check(ctx context.Context) error {
	if !setting.Database.Type.IsPostgreSQL() {
		return nil
	}
	var version int
	if _, err := db.GetEngine(ctx).SQL("SELECT CAST(current_setting('server_version_num') AS INTEGER)").Get(&version); err != nil {
		return err
	}
	if version >= minimum {
		return nil
	}
	refusal := fmt.Errorf("PostgreSQL %d is below the supported minimum %d; use version %d or later", version/10000, minimum/10000, minimum/10000)
	if setting.InstallLock {
		installed, err := db_install.GetMigrationVersion(ctx)
		if err != nil {
			return err
		}
		if installed > 0 {
			setting.LogStartupProblem(1, log.WARN, "%s", refusal.Error())
			return nil
		}
	}
	return refusal
}
