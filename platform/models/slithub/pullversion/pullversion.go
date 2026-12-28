// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pullversion keeps the diff versions of a change request (contract W18-CR02b, BR-CR-02-012): one row per
// head commit and merge base the request had, numbered from 1.
package pullversion

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure" // slithub: NFR-020
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Version is one recorded version of a change request.
type Version struct {
	ID           int64              `xorm:"pk autoincr"`
	RepoID       int64              `xorm:"INDEX NOT NULL"`
	PullID       int64              `xorm:"UNIQUE(pull_version) INDEX(pull_head) NOT NULL"`
	Version      int                `xorm:"UNIQUE(pull_version) NOT NULL"`
	HeadSHA      string             `xorm:"VARCHAR(64) INDEX(pull_head) NOT NULL"`
	MergeBaseSHA string             `xorm:"VARCHAR(64) NOT NULL"`
	PusherID     int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (Version) TableName() string { return "slithub_pull_version" }

func init() {
	db.RegisterModel(new(Version))
	erasure.RegisterActorColumn("slithub_pull_version", "pusher_id") // slithub: NFR-020
}

// Latest returns the highest numbered version of the request, or nil.
func Latest(ctx context.Context, pullID int64) (*Version, error) {
	v := new(Version)
	has, err := db.GetEngine(ctx).Where("pull_id = ?", pullID).Desc("version").Get(v)
	if err != nil || !has {
		return nil, err
	}
	return v, nil
}

// Insert appends v as the next version of its request (v.Version is set). The unique index refuses a concurrent
// duplicate number; the caller may retry.
func Insert(ctx context.Context, v *Version) error {
	latest, err := Latest(ctx, v.PullID)
	if err != nil {
		return err
	}
	v.Version = 1
	if latest != nil {
		v.Version = latest.Version + 1
	}
	_, err = db.GetEngine(ctx).Insert(v)
	return err
}

// List returns the versions of the request in ascending order.
func List(ctx context.Context, pullID int64) ([]*Version, error) {
	var list []*Version
	return list, db.GetEngine(ctx).Where("pull_id = ?", pullID).Asc("version").Find(&list)
}

// GetByVersion returns version n of the request, or nil.
func GetByVersion(ctx context.Context, pullID int64, n int) (*Version, error) {
	v := new(Version)
	has, err := db.GetEngine(ctx).Where("pull_id = ? AND version = ?", pullID, n).Get(v)
	if err != nil || !has {
		return nil, err
	}
	return v, nil
}

// ListByHead returns the versions of the request with that head, in ascending order.
func ListByHead(ctx context.Context, pullID int64, sha string) ([]*Version, error) {
	var list []*Version
	return list, db.GetEngine(ctx).Where("pull_id = ? AND head_sha = ?", pullID, sha).Asc("version").Find(&list)
}

// IsRecorded reports whether sha is the head of a version of the request; with orMergeBase also its merge base.
func IsRecorded(ctx context.Context, pullID int64, sha string, orMergeBase bool) (bool, error) {
	cond := builder.Cond(builder.Eq{"head_sha": sha})
	if orMergeBase {
		cond = builder.Or(cond, builder.Eq{"merge_base_sha": sha})
	}
	return db.GetEngine(ctx).Where("pull_id = ?", pullID).And(cond).Exist(new(Version))
}

// DeleteByPull removes the versions of one request.
func DeleteByPull(ctx context.Context, pullID int64) error {
	_, err := db.GetEngine(ctx).Where("pull_id = ?", pullID).Delete(new(Version))
	return err
}

// DeleteRepoRows removes the versions of every request of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Version))
	return err
}
