// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sizing holds the hardware requirements per size (BR-ADMIN-04-009 Rule 1 to 3), the self check against the
// configured size and the operations documentation page (contract S48 4.1, 4.2).
package sizing

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
)

// ErrNotFound answers a doer who is not a site administrator (R6: 404).
var ErrNotFound = util.NewNotExistErrorf("not found")

// gb is one GB in bytes: 2^30 (unit constant, D6).
const gb = 1 << 30

// HostRules is BR-ADMIN-04-009 Rule 2, the same in every row (D5).
const HostRules = "SSD storage, no burstable instances, swap disabled"

// Size is one row of the requirements table; 0 means "no published minimum" (D5).
type Size struct {
	Name, Users                         string
	CPU, MemoryGB, RootGB, DataGB, IOPS int64
}

// Sizes are exactly the BRD reference values (D5); one source for the page, the self check and the test.
var Sizes = []Size{
	{Name: registry.SizeTrial, Users: "trial", CPU: 4, MemoryGB: 32},
	{Name: registry.SizeSingleNode, Users: "single-node baseline", CPU: 8},
	{Name: registry.SizeLarge, Users: "8,000 to 10,000 and more", CPU: 64, MemoryGB: 512, RootGB: 400, DataGB: 5000, IOPS: 15000},
}

// Component is one row of the component table (Rule 3); every component runs on the one node at every size.
type Component struct {
	Key      string // locale key slithub.opsdocs.c_<Key>
	Name     string
	Required bool
	Where    string // empty: not provided on this platform
}

// Components lists the Rule 3 components and where they run on this platform (4.2).
var Components = []Component{
	{Key: "database", Name: "Database", Required: true, Where: "PostgreSQL 17 or later on the database volume"},
	{Key: "cache", Name: "Cache", Required: true, Where: "the [cache] ADAPTER of app.ini"},
	{Key: "web_workers", Name: "Web workers", Required: true, Where: "the gitea web process"},
	{Key: "background_workers", Name: "Background workers", Required: true, Where: "queues and cron in the gitea process"},
	{Key: "object_storage", Name: "Object storage", Required: true, Where: "local storage on the data volume or MinIO"},
	{Key: "search", Name: "Search", Required: false, Where: "the indexers on the data volume"},
	{Key: "analytics", Name: "Analytics", Required: false},
	{Key: "ai_gateway", Name: "AI gateway", Required: false},
}

// ScalingRules are the rows of the scaling table (BR-ADMIN-04-010); texts: slithub.opsdocs.scale_v_, scale_h_ and scale_d_<key>.
var ScalingRules = []string{"database", "pooler", "cache", "web_workers", "background_workers", "object_storage", "search", "coordination"}

// SizeOf returns the row of name, or the trial row for an unknown name.
func SizeOf(name string) Size {
	for _, s := range Sizes {
		if s.Name == name {
			return s
		}
	}
	return Sizes[0]
}

// LayoutRow is one path of the data volume (D1).
type LayoutRow struct{ Name, Path string }

// Doc is the content of the operations documentation page (4.2).
type Doc struct {
	Sizes      []Size
	HostRules  string
	Components []Component
	Layout     []LayoutRow
	Scaling    []string
}

func isAdmin(doer *user_model.User) bool { return doer != nil && doer.IsAdmin }

// Requirements is the operations documentation for a site administrator; anyone else gets ErrNotFound.
func Requirements(_ context.Context, doer *user_model.User) (*Doc, error) {
	if !isAdmin(doer) {
		return nil, ErrNotFound
	}
	lfs := ""
	if setting.LFS.Storage != nil {
		lfs = setting.LFS.Storage.Path
	}
	return &Doc{
		Sizes: Sizes, HostRules: HostRules, Components: Components, Scaling: ScalingRules,
		Layout: []LayoutRow{
			{"Application data (APP_DATA_PATH)", setting.AppDataPath},
			{"Repositories and their hooks", setting.RepoRootPath},
			{"LFS objects", lfs},
			{"Issue index", setting.Indexer.IssuePath},
			{"Code index", setting.Indexer.RepoPath},
		},
	}, nil
}
