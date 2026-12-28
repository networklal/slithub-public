// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Migration 68 moves accounts from the three plain Gitea themes to the slithub theme once (contract X29, section 4).
// Light, dark and automatic stay as chosen; the colour-blind themes and unknown names are not touched.
func v68Theme(_ context.Context, x db.EngineMigration) error {
	if ok, err := x.IsTableExist("user"); err != nil || !ok {
		return err // a bare test database has no upstream tables
	}
	for _, query := range []string{
		"UPDATE `user` SET `theme` = 'slithub-auto' WHERE `theme` = 'gitea-auto'",
		"UPDATE `user` SET `theme` = 'slithub-light' WHERE `theme` = 'gitea-light'",
		"UPDATE `user` SET `theme` = 'slithub-dark' WHERE `theme` = 'gitea-dark'",
	} {
		if _, err := x.Exec(query); err != nil {
			return err
		}
	}
	return nil
}
