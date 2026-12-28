// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

// LayoutEntry is one row of the documented snapshot structure (contract S38 4.5).
type LayoutEntry struct {
	Path, DataTypes, Description string
}

// Layout is the one table that both writes and documents a snapshot (directory) and an archive (zip):
// the console page renders it under #slithub-backup-layout.
var Layout = []LayoutEntry{
	{"manifest.json", "", "Format, creation time, version, slithub schema, database type, data types and their state, storage types, secrets sources (names only) and the size and SHA-256 of every file."},
	{"database/gitea-db.sql", "database", "Every table of the database in its own SQL syntax."},
	{"repos/<owner>/<name>.git.bundle", "repositories, wikis", "git bundle --all of each repository and wiki; <name>.git.empty for a repository without refs."},
	{"lfs/", "lfs", "Git LFS objects."},
	{"attachments/", "attachments", "Uploads: issue, comment and release attachments."},
	{"packages/", "packages, registry", "Package and container registry blobs."},
	{"artifacts/", "artifacts", "Actions build artifacts."},
	{"actions_log/", "actions_logs", "Actions job logs."},
	{"avatars/", "avatars", "User avatars."},
	{"repo-avatars/", "avatars", "Repository avatars."},
	{"data/", "data", "The rest of the data directory, without the parts above, archives, indexers, queues, sessions, logs and the backup volume."},
	{"custom/", "custom", "The custom directory, when it lies outside the data directory."},
	{"config/app.ini", "config", "The main configuration file."},
	{"config/secrets/<KEY>", "secrets", "Each secret read from a file through a *_URI key (SECRET_KEY, INTERNAL_TOKEN, LFS_JWT_SECRET, JWT_SECRET)."},
}

// dataTypeOrder is the order of manifest data_types; static_sites is not present on this platform (D4).
var dataTypeOrder = []string{
	"database", "repositories", "wikis", "lfs", "attachments", "packages", "registry", "artifacts", "actions_logs",
	"avatars", "data", "custom", "config", "secrets", "static_sites",
}

var dataTypePath = map[string]string{
	"database": "database/", "repositories": "repos/", "wikis": "repos/", "lfs": "lfs/", "attachments": "attachments/",
	"packages": "packages/", "registry": "packages/", "artifacts": "artifacts/", "actions_logs": "actions_log/",
	"avatars": "avatars/", "data": "data/", "custom": "custom/", "config": "config/app.ini", "secrets": "config/secrets/",
	"static_sites": "",
}

// Data type states (contract S38 4.5).
const (
	StateIncluded   = "included"
	StateEmpty      = "empty"
	StateExternal   = "external"
	StateNotPresent = "not present on this platform"
)
