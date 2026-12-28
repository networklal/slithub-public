// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/slithub/checkstate"

	"xorm.io/xorm/schemas"
)

// v46CommitStatusState widens commit_status.state from VARCHAR(7) to VARCHAR(20) so the values of
// modules/slithub/checkstate fit (BR-CR-06-002). SQLite does not enforce the width, so it does nothing there.
func v46CommitStatusState(_ context.Context, x db.EngineMigration) error {
	if x.Dialect().URI().DBType == schemas.SQLITE {
		return nil
	}
	// a fresh database: the upstream sync has not created the table yet and then creates it wide (struct tag)
	if has, err := x.IsTableExist("commit_status"); err != nil || !has {
		return err
	}
	_, err := x.Exec(x.Dialect().ModifyColumnSQL("commit_status", &schemas.Column{
		Name:     "state",
		SQLType:  schemas.SQLType{Name: schemas.Varchar},
		Length:   checkstate.MaxLen,
		Nullable: false,
	}))
	return err
}
