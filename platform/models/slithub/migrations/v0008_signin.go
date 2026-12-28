// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// v8Session is a frozen copy of models/slithub/signin.Session (S4 contract section 3).
type v8Session struct {
	ID              int64              `xorm:"pk autoincr"`
	UserID          int64              `xorm:"INDEX NOT NULL"`
	RememberTokenID string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	IP              string             `xorm:"TEXT"`
	UserAgent       string             `xorm:"TEXT"`
	CreatedUnix     timeutil.TimeStamp `xorm:"created INDEX"`
	LastSeenUnix    timeutil.TimeStamp `xorm:"INDEX"`
}

func (v8Session) TableName() string { return "slithub_session" }

// v8SigninLock is a frozen copy of models/slithub/signin.SigninLock.
type v8SigninLock struct {
	UserID          int64              `xorm:"pk"`
	Failures        int64              `xorm:"NOT NULL"`
	LockedUntilUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix     timeutil.TimeStamp `xorm:"updated"`
}

func (v8SigninLock) TableName() string { return "slithub_signin_lock" }

// v8TwofactorGrace is a frozen copy of models/slithub/signin.TwofactorGrace.
type v8TwofactorGrace struct {
	UserID      int64              `xorm:"pk"`
	StartedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (v8TwofactorGrace) TableName() string { return "slithub_twofactor_grace" }

func v8CreateSignin(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v8Session), new(v8SigninLock), new(v8TwofactorGrace))
}
