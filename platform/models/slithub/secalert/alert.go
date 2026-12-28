// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package secalert stores secret-scanning alerts and per-repository security settings (contract S37 section 3,
// BR-IAM-04-003, BR-IAM-04-009).
package secalert

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Alert states and kinds.
const (
	StateOpen      = "open"
	StateDismissed = "dismissed"
	StateResolved  = "resolved"

	KindDetected = "detected"
	KindManual   = "manual"
)

// States are the valid states in display order.
var States = []string{StateOpen, StateDismissed, StateResolved}

// ErrAlertNotExist is the 404 of an alert that is not in the repository.
var ErrAlertNotExist = util.ErrorWrap(util.ErrNotExist, "secret alert not found")

// Alert is a row of slithub_secret_alert; it never holds the secret value.
type Alert struct {
	ID          int64              `xorm:"pk autoincr"`
	RepoID      int64              `xorm:"NOT NULL INDEX(r)"`
	State       string             `xorm:"VARCHAR(10) NOT NULL INDEX(r)"`
	Kind        string             `xorm:"VARCHAR(10) NOT NULL"`
	Title       string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CommitSHA   string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Path        string             `xorm:"TEXT"`
	Pattern     string             `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	AuthorID    int64              `xorm:"NOT NULL DEFAULT 0 INDEX"`
	CreatedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	StateBy     int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix timeutil.TimeStamp `xorm:"updated"`
}

func (Alert) TableName() string { return "slithub_secret_alert" }

func init() {
	db.RegisterModel(new(Alert))
	db.RegisterModel(new(Setting))
	erasure.RegisterActorColumn("slithub_secret_alert", "author_id")
	erasure.RegisterActorColumn("slithub_secret_alert", "created_by")
	erasure.RegisterActorColumn("slithub_secret_alert", "state_by")
	erasure.RegisterActorColumn("slithub_security_setting", "updated_by")
}

// CreateAlert inserts a in the caller's transaction.
func CreateAlert(ctx context.Context, a *Alert) error { return db.Insert(ctx, a) }

// GetAlert returns alert id of repoID, ErrAlertNotExist for another repository.
func GetAlert(ctx context.Context, repoID, id int64) (*Alert, error) {
	a := new(Alert)
	has, err := db.GetEngine(ctx).Where(builder.Eq{"id": id, "repo_id": repoID}).Get(a)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrAlertNotExist
	}
	return a, nil
}

// UpdateState sets the state of a and who set it.
func UpdateState(ctx context.Context, a *Alert, state string, doerID int64) error {
	a.State, a.StateBy = state, doerID
	_, err := db.GetEngine(ctx).Where(builder.Eq{"id": a.ID, "repo_id": a.RepoID}).Cols("state", "state_by", "updated_unix").Update(a)
	return err
}

// FindOptions filter FindAlerts. AuthorID > 0 lists the detected alerts of that pusher only.
type FindOptions struct {
	db.ListOptions
	RepoID   int64
	AuthorID int64
	State    string
}

func (o FindOptions) cond() builder.Cond {
	c := builder.NewCond().And(builder.Eq{"repo_id": o.RepoID})
	if o.AuthorID > 0 {
		c = c.And(builder.Eq{"kind": KindDetected, "author_id": o.AuthorID})
	}
	if o.State != "" {
		c = c.And(builder.Eq{"state": o.State})
	}
	return c
}

// FindAlerts lists alerts newest first with the total count.
func FindAlerts(ctx context.Context, opts FindOptions) ([]*Alert, int64, error) {
	sess := db.GetEngine(ctx).Where(opts.cond()).OrderBy("id DESC")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts.ListOptions)
	}
	out := make([]*Alert, 0)
	n, err := sess.FindAndCount(&out)
	return out, n, err
}

// Exists reports whether a detected alert of the same commit, path and pattern is stored.
func Exists(ctx context.Context, repoID int64, sha, path, pattern string) (bool, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"repo_id": repoID, "kind": KindDetected, "commit_sha": sha, "pattern": pattern}).
		And("path = ?", path).Exist(new(Alert))
}

// DeleteRepoRows deletes the alerts and the settings of a deleted repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	if _, err := db.GetEngine(ctx).Where(builder.Eq{"repo_id": repoID}).Delete(new(Alert)); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Where(builder.Eq{"repo_id": repoID}).Delete(new(Setting))
	return err
}
