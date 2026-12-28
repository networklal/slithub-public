// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secalert

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// Setting is a row of slithub_security_setting: the security settings of one repository (no row = all off).
type Setting struct {
	RepoID         int64              `xorm:"pk"`
	SecretScanning bool               `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy      int64              `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix    timeutil.TimeStamp `xorm:"updated"`
}

func (Setting) TableName() string { return "slithub_security_setting" }

// GetSetting returns the settings of repoID; absent is the zero value (off).
func GetSetting(ctx context.Context, repoID int64) (*Setting, error) {
	s := &Setting{RepoID: repoID}
	if _, err := db.GetEngine(ctx).ID(repoID).Get(s); err != nil {
		return nil, err
	}
	return s, nil
}

// SetSetting stores s and returns the previous secret_scanning value.
func SetSetting(ctx context.Context, s *Setting) (bool, error) {
	cur := new(Setting)
	has, err := db.GetEngine(ctx).ID(s.RepoID).Get(cur)
	if err != nil {
		return false, err
	}
	if !has {
		return false, db.Insert(ctx, s)
	}
	_, err = db.GetEngine(ctx).ID(s.RepoID).Cols("secret_scanning", "updated_by", "updated_unix").Update(s)
	return cur.SecretScanning, err
}
