// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// OrgRepoRole is the all-repository role of a user in an organisation (BR-IAM-04-005).
type OrgRepoRole struct {
	ID          int64              `xorm:"pk autoincr"`
	OrgID       int64              `xorm:"UNIQUE(r) NOT NULL"`
	UID         int64              `xorm:"UNIQUE(r) INDEX NOT NULL"`
	Mode        perm.AccessMode    `xorm:"NOT NULL"`
	UpdatedBy   int64              `xorm:""`
	UpdatedUnix timeutil.TimeStamp `xorm:"updated"`
}

func (OrgRepoRole) TableName() string { return "slithub_org_repo_role" }

// RepoRole is the highest all-repository role of uid over the given organisations.
func RepoRole(ctx context.Context, uid int64, orgIDs []int64) (perm.AccessMode, error) {
	rows := make([]*OrgRepoRole, 0)
	if err := db.GetEngine(ctx).Where(builder.Eq{"uid": uid}.And(builder.In("org_id", orgIDs))).Find(&rows); err != nil {
		return perm.AccessModeNone, err
	}
	m := perm.AccessModeNone
	for _, r := range rows {
		m = max(m, r.Mode)
	}
	return m, nil
}

// GetRepoRole returns the role row of uid in orgID, nil when absent.
func GetRepoRole(ctx context.Context, orgID, uid int64) (*OrgRepoRole, error) {
	r := new(OrgRepoRole)
	has, err := db.GetEngine(ctx).Where("org_id = ? AND uid = ?", orgID, uid).Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

// SetRepoRole inserts or replaces the role of uid in orgID.
func SetRepoRole(ctx context.Context, orgID, uid int64, mode perm.AccessMode, by int64) error {
	r, err := GetRepoRole(ctx, orgID, uid)
	if err != nil {
		return err
	}
	if r == nil {
		return db.Insert(ctx, &OrgRepoRole{OrgID: orgID, UID: uid, Mode: mode, UpdatedBy: by})
	}
	r.Mode, r.UpdatedBy = mode, by
	_, err = db.GetEngine(ctx).ID(r.ID).Cols("mode", "updated_by", "updated_unix").Update(r)
	return err
}

// DeleteRepoRole removes the role; false when there was none.
func DeleteRepoRole(ctx context.Context, orgID, uid int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("org_id = ? AND uid = ?", orgID, uid).Delete(new(OrgRepoRole))
	return n > 0, err
}

// ListRepoRoles lists the roles of an organisation ordered by user name, paged in SQL, with the total count.
func ListRepoRoles(ctx context.Context, orgID int64, opts db.ListOptions) ([]*OrgRepoRole, int64, error) {
	sess := db.GetEngine(ctx).Table("slithub_org_repo_role").
		Join("INNER", "`user`", "`user`.id = slithub_org_repo_role.uid").
		Where(builder.Eq{"slithub_org_repo_role.org_id": orgID}).
		OrderBy("`user`.lower_name")
	if !opts.ListAll {
		db.SetSessionPagination(sess, &opts)
	}
	rows := make([]*OrgRepoRole, 0)
	total, err := sess.Select("slithub_org_repo_role.*").FindAndCount(&rows)
	return rows, total, err
}
