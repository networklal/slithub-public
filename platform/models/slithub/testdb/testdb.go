// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package testdb lets the unit-test database run on PostgreSQL 17 when SLITHUB_TEST_PGSQL_HOST is set (X4-46,
// A-57); without it the upstream SQLite file is used unchanged.
package testdb

import (
	"database/sql"
	"fmt"
	"os"

	"gitea.dev/models/db"
	"gitea.dev/modules/setting"
)

func pgHost() string { return os.Getenv("SLITHUB_TEST_PGSQL_HOST") }

// ConnStr is the driver and connection string of the test engine: the upstream SQLite options, or a fresh database
// slithub_test_<pid> on SLITHUB_TEST_PGSQL_HOST (user SLITHUB_TEST_PGSQL_USER, trust auth, sslmode disable).
func ConnStr(sqliteFile string) (driver, connStr string, err error) {
	host := pgHost()
	if host == "" {
		return db.ConnStr(db.ConnOptions{Type: setting.DatabaseTypeSQLite3, SQLitePath: sqliteFile, SQLiteBusyTimeout: setting.DefaultSQLiteBusyTimeout})
	}
	user := os.Getenv("SLITHUB_TEST_PGSQL_USER")
	name := fmt.Sprintf("slithub_test_%d", os.Getpid())
	adminDriver, adminConn, err := db.ConnStr(db.ConnOptions{Type: "postgres", Host: host, User: user, Database: "postgres", SSLMode: "disable"})
	if err != nil {
		return "", "", err
	}
	admin, err := sql.Open(adminDriver, adminConn)
	if err != nil {
		return "", "", err
	}
	defer admin.Close()
	if _, err := admin.Exec("DROP DATABASE IF EXISTS " + name); err != nil {
		return "", "", err
	}
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		return "", "", err
	}
	return db.ConnStr(db.ConnOptions{Type: "postgres", Host: host, User: user, Database: name, SSLMode: "disable"})
}

// SetType sets setting.Database.Type to postgres when the PostgreSQL run is on.
func SetType() {
	if pgHost() != "" {
		setting.Database.Type = "postgres"
	}
}
