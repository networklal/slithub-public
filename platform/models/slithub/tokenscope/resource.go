// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// Kinds and roles of project and group tokens.
const (
	KindProject = "project"
	KindGroup   = "group"

	RoleReporter   = "reporter"
	RoleDeveloper  = "developer"
	RoleMaintainer = "maintainer"
)

// ResourceToken marks a bot user as the account of a project or group token (side table of the bot's user.id).
type ResourceToken struct {
	UserID      int64              `xorm:"pk"`
	Kind        string             `xorm:"VARCHAR(16) NOT NULL"`
	Role        string             `xorm:"VARCHAR(16) NOT NULL"`
	OrgID       int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	RepoID      int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	TeamID      int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy   int64              `xorm:"NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (ResourceToken) TableName() string { return "slithub_resource_token" }

// GetResourceToken returns the row of the bot userID, or nil.
func GetResourceToken(ctx context.Context, userID int64) (*ResourceToken, error) {
	row := &ResourceToken{}
	has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// InsertResourceToken stores a new row.
func InsertResourceToken(ctx context.Context, row *ResourceToken) error {
	if row.CreatedUnix == 0 {
		row.CreatedUnix = timeutil.TimeStampNow()
	}
	return db.Insert(ctx, row)
}

// ListResourceTokens lists the bots of a project (kind project, targetID the repository) or a group (kind group,
// targetID the organisation), newest first.
func ListResourceTokens(ctx context.Context, kind string, targetID int64, opts db.ListOptions) ([]*ResourceToken, int64, error) {
	col := "repo_id"
	if kind == KindGroup {
		col = "org_id"
	}
	sess := db.GetEngine(ctx).Where("kind = ? AND "+col+" = ?", kind, targetID).Desc("created_unix", "user_id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var rows []*ResourceToken
	n, err := sess.FindAndCount(&rows)
	return rows, n, err
}

// ListByOrg lists the group bots of organisation orgID and the project bots of its repositories (X11-33).
func ListByOrg(ctx context.Context, orgID int64) ([]*ResourceToken, error) {
	var rows []*ResourceToken
	return rows, db.GetEngine(ctx).
		Where("kind = ? AND org_id = ?", KindGroup, orgID).
		Or("kind = ? AND repo_id IN (SELECT id FROM repository WHERE owner_id = ?)", KindProject, orgID).
		Find(&rows)
}
