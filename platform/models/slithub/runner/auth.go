// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// Auth is the slithub_runner_auth row of a runner created with a per-runner authentication token (contract S39
// section 3, BR-IAM-05-016): the last eight characters of the token find the runner at Register; the value itself
// is only the salted hash on action_runner. Orphan rows of runners deleted by upstream are ignored by every lookup.
type Auth struct {
	RunnerID       int64              `xorm:"pk"`
	TokenLastEight string             `xorm:"VARCHAR(8) NOT NULL INDEX"`
	CreatedBy      int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	RegisteredUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	RotatedUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (Auth) TableName() string { return "slithub_runner_auth" }

func init() {
	db.RegisterModel(new(Auth))
}

// GetAuth returns the row of runnerID, nil when there is none.
func GetAuth(ctx context.Context, runnerID int64) (*Auth, error) {
	a := &Auth{}
	has, err := db.GetEngine(ctx).Where("runner_id = ?", runnerID).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// FindAuthByLastEight returns the rows whose token ends with lastEight.
func FindAuthByLastEight(ctx context.Context, lastEight string) ([]*Auth, error) {
	var rows []*Auth
	return rows, db.GetEngine(ctx).Where("token_last_eight = ?", lastEight).Find(&rows)
}

// SaveAuth inserts a or updates every column of the row with its runner ID.
func SaveAuth(ctx context.Context, a *Auth) error {
	has, err := db.GetEngine(ctx).Where("runner_id = ?", a.RunnerID).Exist(new(Auth))
	if err != nil {
		return err
	}
	if !has {
		return db.Insert(ctx, a)
	}
	_, err = db.GetEngine(ctx).Where("runner_id = ?", a.RunnerID).AllCols().Update(a)
	return err
}

// DeleteAuth removes the row of runnerID.
func DeleteAuth(ctx context.Context, runnerID int64) error {
	_, err := db.GetEngine(ctx).Where("runner_id = ?", runnerID).Delete(new(Auth))
	return err
}
