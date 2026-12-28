// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package serviceaccount stores the level of service accounts: upstream bot users with a slithub_service_account row
// (contract S15, BR-IAM-05-029). It imports neither models/user nor models/organization (models/auth imports
// models/slithub/credential, which joins this table), so organisation ownership is checked in services/slithub/token.
package serviceaccount

import (
	"context"
	"slices"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

func init() {
	db.RegisterModel(new(ServiceAccount))
}

// Levels of a service account.
const (
	LevelInstance = "instance"
	LevelOrg      = "org"
	LevelRepo     = "repo"
)

// ServiceAccount is the side row of a service account (side table of user.id).
type ServiceAccount struct {
	UserID      int64              `xorm:"pk"`
	Level       string             `xorm:"VARCHAR(16) NOT NULL"`
	OrgID       int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	RepoID      int64              `xorm:"INDEX NOT NULL DEFAULT 0"`
	CreatedBy   int64              `xorm:"NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (ServiceAccount) TableName() string { return "slithub_service_account" }

// Get returns the row of userID, or nil when the user is not a service account.
func Get(ctx context.Context, userID int64) (*ServiceAccount, error) {
	row := &ServiceAccount{}
	has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// Insert stores a new row.
func Insert(ctx context.Context, row *ServiceAccount) error {
	return db.Insert(ctx, row)
}

// List returns the rows of one organisation (orgID > 0, level org) or all rows (orgID 0), newest first.
func List(ctx context.Context, orgID int64, opts db.ListOptions) ([]*ServiceAccount, int64, error) {
	sess := db.GetEngine(ctx).Desc("created_unix", "user_id")
	if orgID > 0 {
		sess = sess.Where("org_id = ? AND level = ?", orgID, LevelOrg)
	}
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var rows []*ServiceAccount
	n, err := sess.FindAndCount(&rows)
	return rows, n, err
}

// DeleteRow deletes the row of userID; it is the erasure cleaner of this table.
func DeleteRow(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(ServiceAccount))
}

func userName(ctx context.Context, id int64) string {
	var name string
	if _, err := db.GetEngine(ctx).Table("user").Where("id = ?", id).Cols("name").Get(&name); err != nil || name == "" {
		return "#" + strconv.FormatInt(id, 10)
	}
	return name
}

// MayJoin refuses an organisation-level account outside its organisation tree and a repository-level account
// outside its repository (BR-IAM-05-029 Rule 5); orgID is the owner of the target, repoID the repository or 0 for a
// team. Non-accounts and instance accounts may join anything.
func MayJoin(ctx context.Context, userID, orgID, repoID int64) error {
	row, err := Get(ctx, userID)
	if err != nil || row == nil {
		return err
	}
	switch row.Level {
	case LevelOrg:
		if orgID == row.OrgID || slices.Contains(grouptree.Ancestors(orgID), row.OrgID) {
			return nil
		}
		return util.ErrorWrap(util.ErrPermissionDenied, "service account %s may join only organisation %s and its subgroups (rule service_account_level)",
			userName(ctx, userID), userName(ctx, row.OrgID))
	case LevelRepo:
		if repoID != 0 && repoID == row.RepoID {
			return nil
		}
		return util.ErrorWrap(util.ErrPermissionDenied, "service account %s may join only repository %d (rule service_account_level)",
			userName(ctx, userID), row.RepoID)
	}
	return nil
}
