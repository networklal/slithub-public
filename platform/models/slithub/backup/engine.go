// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"errors"
	"fmt"
	"os"

	"gitea.dev/models/db"

	"xorm.io/xorm"
	"xorm.io/xorm/schemas"
)

// xormOf returns the engine behind ctx (contract S38 4.9); db.GetEngine returns a session that names its engine.
func xormOf(ctx context.Context) (*xorm.Engine, error) {
	e, ok := db.GetEngine(ctx).(interface{ Engine() *xorm.Engine })
	if !ok {
		return nil, errors.New("backup: the database engine is not available")
	}
	return e.Engine(), nil
}

// DumpAll writes every table of the database to path in its own SQL syntax: the registered models with their
// declared columns (as db.DumpDatabase), the upstream version table, and every other table of the schema with
// the columns the database reports, so that slithub_version and the frozen migration tables are not lost.
func DumpAll(ctx context.Context, path string) error {
	x, err := xormOf(ctx)
	if err != nil {
		return err
	}
	beans, err := db.NamesToBean()
	if err != nil {
		return err
	}
	type Version struct {
		ID      int64 `xorm:"pk autoincr"`
		Version int64
	}
	metas, err := x.DBMetas()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, t := range metas {
		present[t.Name] = true
	}
	if present["version"] {
		beans = append(beans, &Version{})
	}
	var tbs []*schemas.Table
	seen := map[string]bool{}
	for _, b := range beans {
		t, err := x.TableInfo(b)
		if err != nil {
			return err
		}
		if !seen[t.Name] {
			seen[t.Name] = true
			tbs = append(tbs, t)
		}
	}
	for _, t := range metas {
		if !seen[t.Name] {
			seen[t.Name] = true
			tbs = append(tbs, t)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := x.DumpTables(tbs, f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ImportFile runs the statements of a dump written by DumpAll.
func ImportFile(ctx context.Context, path string) error {
	x, err := xormOf(ctx)
	if err != nil {
		return err
	}
	sess := x.NewSession()
	defer sess.Close()
	if _, err := sess.Context(ctx).ImportFile(path); err != nil { // the caller's context reaches the statements (X16f tests)
		return fmt.Errorf("import %s: %w", path, err)
	}
	return nil
}

// TableNames lists the tables of the database.
func TableNames(ctx context.Context) ([]string, error) {
	x, err := xormOf(ctx)
	if err != nil {
		return nil, err
	}
	metas, err := x.DBMetas()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(metas))
	for i, t := range metas {
		names[i] = t.Name
	}
	return names, nil
}

// DropAllTables drops every table of the database (restore --force).
func DropAllTables(ctx context.Context) error {
	x, err := xormOf(ctx)
	if err != nil {
		return err
	}
	names, err := TableNames(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := x.DropTables(n); err != nil {
			return err
		}
	}
	return nil
}
