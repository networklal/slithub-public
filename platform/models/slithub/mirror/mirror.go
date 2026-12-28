// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mirror stores the SSH key and host key of SSH push mirrors (contract W18-REPO03b D14, BR-REPO-03-029).
// It is a leaf: models/repo imports it.
package mirror

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(MirrorSSH))
}

// Host key sources.
const (
	SourceDetected = "detected"
	SourceManual   = "manual"
)

// MirrorSSH is the SSH side of one push mirror. PrivateKey is encrypted with SECRET_KEY.
type MirrorSSH struct {
	ID           int64              `xorm:"pk autoincr"`
	PushMirrorID int64              `xorm:"UNIQUE NOT NULL"`
	RepoID       int64              `xorm:"INDEX NOT NULL"`
	PublicKey    string             `xorm:"TEXT NOT NULL"`
	PrivateKey   string             `xorm:"TEXT NOT NULL"`
	Host         string             `xorm:"VARCHAR(255) NOT NULL"`
	Port         string             `xorm:"VARCHAR(5) NOT NULL"`
	HostKey      string             `xorm:"TEXT"`
	Fingerprint  string             `xorm:"VARCHAR(64)"`
	Source       string             `xorm:"VARCHAR(10)"`
	AcceptedUnix int64              `xorm:"NOT NULL DEFAULT 0"`
	AcceptedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (MirrorSSH) TableName() string { return "slithub_mirror_ssh" }

// Get returns the row of a push mirror, or nil.
func Get(ctx context.Context, pushMirrorID int64) (*MirrorSSH, error) {
	row := &MirrorSSH{}
	has, err := db.GetEngine(ctx).Where("push_mirror_id = ?", pushMirrorID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// ListByRepo returns the rows of a repository by push mirror ID.
func ListByRepo(ctx context.Context, repoID int64) (map[int64]*MirrorSSH, error) {
	rows := []*MirrorSSH{}
	if err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Find(&rows); err != nil {
		return nil, err
	}
	res := make(map[int64]*MirrorSSH, len(rows))
	for _, r := range rows {
		res[r.PushMirrorID] = r
	}
	return res, nil
}

// SetHostKey stores the host key and acceptance columns of row.
func SetHostKey(ctx context.Context, row *MirrorSSH) error {
	_, err := db.GetEngine(ctx).ID(row.ID).Cols("host_key", "fingerprint", "source", "accepted_unix", "accepted_by").Update(row)
	return err
}

// Accept marks the host key accepted only while it still has the fingerprint; false when it does not.
func Accept(ctx context.Context, pushMirrorID int64, fingerprint string, doerID, now int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("push_mirror_id = ? AND fingerprint = ?", pushMirrorID, fingerprint).
		Cols("accepted_unix", "accepted_by").Update(&MirrorSSH{AcceptedUnix: now, AcceptedBy: doerID})
	return n > 0, err
}

// DeleteByPushMirrors removes the rows of the push mirrors.
func DeleteByPushMirrors(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.GetEngine(ctx).In("push_mirror_id", ids).Delete(new(MirrorSSH))
	return err
}
