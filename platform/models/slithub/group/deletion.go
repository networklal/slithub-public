// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// GroupDeletion is the pending deletion of a group and its subtree (contract S11 section 3, BR-ORG-01-028).
type GroupDeletion struct {
	OrgID       int64              `xorm:"pk"`
	DeletedBy   int64              `xorm:"NOT NULL INDEX"` // 0 after the C2 cleaner: deleter missing
	DeletedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	DueUnix     timeutil.TimeStamp `xorm:"NOT NULL INDEX"`
}

func (GroupDeletion) TableName() string { return "slithub_group_deletion" }

// GroupDeletionRepo records a repository the first delete archived, so restore unarchives exactly those.
type GroupDeletionRepo struct {
	RepoID int64 `xorm:"pk"`
	OrgID  int64 `xorm:"NOT NULL INDEX"`
}

func (GroupDeletionRepo) TableName() string { return "slithub_group_deletion_repo" }

func init() {
	db.RegisterModel(new(GroupDeletion))
	db.RegisterModel(new(GroupDeletionRepo))
	erasure.RegisterCleaner("slithub_group_deletion", ClearDeleter)
}

// loadPending fills the grouptree pending set from the table.
func loadPending(ctx context.Context) error {
	var ids []int64
	if err := db.GetEngine(ctx).Table("slithub_group_deletion").Cols("org_id").Find(&ids); err != nil {
		return err
	}
	grouptree.SetPending(ids)
	return nil
}

// ClearDeleter sets deleted_by to 0 on the account's rows (C2:26); it runs inside the account deletion transaction.
func ClearDeleter(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("deleted_by = ?", userID).Cols("deleted_by").NoAutoTime().Update(&GroupDeletion{DeletedBy: 0})
}

// InsertDeletion stores the row, archives every not-archived repository of the subtree and records it; it returns
// the archived repository IDs.
func InsertDeletion(ctx context.Context, d *GroupDeletion, subtree []int64) ([]int64, error) {
	return db.WithTx2(ctx, func(ctx context.Context) ([]int64, error) {
		if err := raiseVersion(ctx); err != nil {
			return nil, err
		}
		if err := db.Insert(ctx, d); err != nil {
			return nil, err
		}
		var ids []int64
		if err := db.GetEngine(ctx).Table("repository").
			Where(builder.In("owner_id", subtree).And(builder.Eq{"is_archived": false})).
			Cols("id").Find(&ids); err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, nil
		}
		rows := make([]*GroupDeletionRepo, 0, len(ids))
		for _, id := range ids {
			rows = append(rows, &GroupDeletionRepo{RepoID: id, OrgID: d.OrgID})
		}
		if err := db.Insert(ctx, rows); err != nil {
			return nil, err
		}
		if _, err := db.GetEngine(ctx).Table("repository").In("id", ids).
			Update(map[string]any{"is_archived": true, "archived_unix": d.DeletedUnix}); err != nil {
			return nil, err
		}
		return ids, nil
	})
}

// DeleteDeletion unarchives the recorded repositories still owned by the subtree and deletes the repo rows and the
// row; it returns the unarchived repository IDs.
func DeleteDeletion(ctx context.Context, orgID int64, subtree []int64) ([]int64, error) {
	return db.WithTx2(ctx, func(ctx context.Context) ([]int64, error) {
		if err := raiseVersion(ctx); err != nil {
			return nil, err
		}
		var ids []int64
		if err := db.GetEngine(ctx).Table("repository").
			Where(builder.In("id", builder.Select("repo_id").From("slithub_group_deletion_repo").Where(builder.Eq{"org_id": orgID})).
				And(builder.In("owner_id", subtree))).
			Cols("id").Find(&ids); err != nil {
			return nil, err
		}
		if len(ids) > 0 {
			if _, err := db.GetEngine(ctx).Table("repository").In("id", ids).
				Update(map[string]any{"is_archived": false, "archived_unix": 0}); err != nil {
				return nil, err
			}
		}
		if _, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Delete(&GroupDeletionRepo{}); err != nil {
			return nil, err
		}
		if _, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Delete(&GroupDeletion{}); err != nil {
			return nil, err
		}
		return ids, nil
	})
}

// DropDeletions deletes the rows and repo rows of these groups without unarchiving (purge).
func DropDeletions(ctx context.Context, orgIDs []int64) error {
	if len(orgIDs) == 0 {
		return nil
	}
	return withVersion(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).In("org_id", orgIDs).Delete(&GroupDeletionRepo{}); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).In("org_id", orgIDs).Delete(&GroupDeletion{})
		return err
	})
}

// GetDeletion returns the group's own row.
func GetDeletion(ctx context.Context, orgID int64) (*GroupDeletion, bool, error) {
	d := &GroupDeletion{}
	has, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Get(d)
	if err != nil || !has {
		return nil, false, err
	}
	return d, true, nil
}

// DueDeletions lists the rows with due_unix <= now, oldest due first.
func DueDeletions(ctx context.Context, now timeutil.TimeStamp) ([]*GroupDeletion, error) {
	var rows []*GroupDeletion
	return rows, db.GetEngine(ctx).Where("due_unix <= ?", now).OrderBy("due_unix, org_id").Find(&rows)
}

// ListDeletions lists every row by due time, paged.
func ListDeletions(ctx context.Context, opts db.ListOptions) ([]*GroupDeletion, int64, error) {
	total, err := db.GetEngine(ctx).Count(new(GroupDeletion))
	if err != nil {
		return nil, 0, err
	}
	sess := db.GetEngine(ctx).OrderBy("due_unix, org_id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var rows []*GroupDeletion
	return rows, total, sess.Find(&rows)
}
