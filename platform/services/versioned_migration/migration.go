// Copyright 2025 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package versioned_migration

import (
	"context"

	"gitea.dev/modelmigration"
	"gitea.dev/models/db"
	slithub_dbversion "gitea.dev/models/slithub/dbversion"   // slithub: BR-ADMIN-04-026
	slithub_migrations "gitea.dev/models/slithub/migrations" // slithub: 0008
	"gitea.dev/modules/globallock"
)

func Migrate(ctx context.Context, x db.EngineMigration) error {
	// only one instance can do the migration at the same time if there are multiple instances
	release, err := globallock.Lock(ctx, "gitea_versioned_migration")
	if err != nil {
		return err
	}
	defer release()

	if err := slithub_dbversion.Check(ctx); err != nil { // slithub: BR-ADMIN-04-026 before anything is written
		return err // slithub: BR-ADMIN-04-026
	} // slithub: BR-ADMIN-04-026
	if err := modelmigration.Migrate(ctx, x); err != nil { // slithub: 0008
		return err // slithub: 0008
	} // slithub: 0008
	return slithub_migrations.Migrate(ctx, x) // slithub: 0008
}
