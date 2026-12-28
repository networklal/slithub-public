// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repodeletion holds the pending deletions of repositories (contract S18 section 3, BR-ORG-03-005). It does
// not import models/repo, so models/repo may import it to hide pending repositories.
package repodeletion

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
	"xorm.io/xorm"
)

// RepoDeletion is one pending repository deletion.
type RepoDeletion struct {
	RepoID      int64              `xorm:"pk"`
	DeletedBy   int64              `xorm:"NOT NULL INDEX"` // 0 after the C2 cleaner
	DeletedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	DueUnix     timeutil.TimeStamp `xorm:"NOT NULL INDEX"`
}

func (RepoDeletion) TableName() string { return "slithub_repo_deletion" }

func init() {
	db.RegisterModel(new(RepoDeletion))
	// C2, A-99; registered beside the table (moved from services/slithub/repopolicy, X8-23 widened test)
	erasure.RegisterCleaner("slithub_repo_deletion", ClearDeleter)
}

// NotPendingCond keeps rows whose repository ID column idCol has no pending deletion.
func NotPendingCond(idCol string) builder.Cond {
	return builder.NotIn(idCol, builder.Select("repo_id").From("slithub_repo_deletion"))
}

// PendingIDByName returns the ID of the pending repository of an owner with that name (case-insensitive), 0 if none.
// It returns an ID, not a repository: models/repo imports this package.
func PendingIDByName(ctx context.Context, ownerID int64, name string) (int64, error) {
	var id int64
	_, err := db.GetEngine(ctx).Table("repository").Select("repository.id").
		Join("INNER", "slithub_repo_deletion", "slithub_repo_deletion.repo_id = repository.id").
		Where("repository.owner_id = ? AND repository.lower_name = ?", ownerID, strings.ToLower(name)).Get(&id)
	return id, err
}

// Insert stores a pending deletion.
func Insert(ctx context.Context, d *RepoDeletion) error {
	return db.Insert(ctx, d)
}

// Get returns the row of a repository.
func Get(ctx context.Context, repoID int64) (*RepoDeletion, bool, error) {
	d := &RepoDeletion{}
	has, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Get(d)
	if err != nil || !has {
		return nil, false, err
	}
	return d, true, nil
}

// IsPending reports whether the repository is pending deletion.
func IsPending(ctx context.Context, repoID int64) (bool, error) {
	return db.GetEngine(ctx).Where("repo_id = ?", repoID).Exist(new(RepoDeletion))
}

// Delete removes the row of a repository (restore or purge).
func Delete(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(RepoDeletion))
	return err
}

// DeleteRowCount removes exactly the row d (the table has no ID column besides the repository ID, so the row is
// identified by all its fields) and tells how many rows it removed: a replaced row is not removed (H12, H1).
func DeleteRowCount(ctx context.Context, d *RepoDeletion) (int64, error) {
	return db.GetEngine(ctx).Where("repo_id = ? AND deleted_by = ? AND deleted_unix = ? AND due_unix = ?",
		d.RepoID, d.DeletedBy, d.DeletedUnix, d.DueUnix).Delete(new(RepoDeletion))
}

// Due lists the rows with due_unix <= now, oldest due first.
func Due(ctx context.Context, now timeutil.TimeStamp) ([]*RepoDeletion, error) {
	var rows []*RepoDeletion
	return rows, db.GetEngine(ctx).Where("due_unix <= ?", now).OrderBy("due_unix, repo_id").Find(&rows)
}

// List lists rows by due time; nil ownerIDs lists all; keyword matches repository.lower_name.
func List(ctx context.Context, ownerIDs []int64, keyword string, opts db.ListOptions) ([]*RepoDeletion, int64, error) {
	cond := builder.NewCond()
	if ownerIDs != nil {
		cond = cond.And(builder.In("repository.owner_id", ownerIDs))
	}
	if keyword != "" {
		cond = cond.And(builder.Like{"repository.lower_name", strings.ToLower(keyword)})
	}
	sess := func() *xorm.Session {
		return db.GetEngine(ctx).Table("slithub_repo_deletion").
			Join("INNER", "repository", "repository.id = slithub_repo_deletion.repo_id").Where(cond)
	}
	total, err := sess().Count()
	if err != nil {
		return nil, 0, err
	}
	s := sess().Select("slithub_repo_deletion.*").OrderBy("slithub_repo_deletion.due_unix, slithub_repo_deletion.repo_id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(s, &opts)
	}
	var rows []*RepoDeletion
	return rows, total, s.Find(&rows)
}

// ClearDeleter sets deleted_by to 0 on the account's rows (C2:26, A-99); it runs inside the account deletion transaction.
func ClearDeleter(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("deleted_by = ?", userID).Cols("deleted_by").NoAutoTime().Update(&RepoDeletion{DeletedBy: 0})
}
