// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package lfsuser holds the users an administrator turned Git LFS off for (contract W18-REPO0407 D13,
// BR-REPO-07-002). A row means "LFS off for every repository this user owns".
package lfsuser

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

// UserOff is a row of slithub_lfs_user_off.
type UserOff struct {
	ID          int64              `xorm:"pk autoincr"`
	UserID      int64              `xorm:"UNIQUE NOT NULL"`
	SetBy       int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (UserOff) TableName() string { return "slithub_lfs_user_off" }

func init() {
	db.RegisterModel(new(UserOff))
	erasure.RegisterCleaner("slithub_lfs_user_off", DeleteUserRows)
	erasure.RegisterActorColumn("slithub_lfs_user_off", "set_by")
}

// DeleteUserRows deletes the row of uid itself (erasure).
func DeleteUserRows(ctx context.Context, uid int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", uid).Delete(new(UserOff))
}

// IsOff reports whether LFS is off for the repositories of userID.
func IsOff(ctx context.Context, userID int64) (bool, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Exist(new(UserOff))
}

// SetOff stores or removes the switch of userID; changed is false when it was already so.
func SetOff(ctx context.Context, userID, doerID int64, off bool) (changed bool, err error) {
	if !off {
		n, err := DeleteUserRows(ctx, userID)
		return n > 0, err
	}
	if has, err := IsOff(ctx, userID); err != nil || has {
		return false, err
	}
	_, err = db.GetEngine(ctx).Insert(&UserOff{UserID: userID, SetBy: doerID, CreatedUnix: timeutil.TimeStampNow()})
	return err == nil, err
}
