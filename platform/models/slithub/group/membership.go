// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
	"xorm.io/xorm"
)

// MembershipRow is one membership of a group: a user and the group (the group itself or an ancestor) that holds
// the org_user row (BR-ORG-02-012).
type MembershipRow struct {
	UserID int64
	OrgID  int64
}

// ListMemberships lists the org_user rows of orgID and of its ancestors, ancestor rows only for non-restricted
// users, by user name with the direct row first; filtered and paged in SQL.
func ListMemberships(ctx context.Context, orgID int64, opts db.ListOptions) ([]*MembershipRow, int64, error) {
	cond := builder.In("org_user.org_id", append([]int64{orgID}, grouptree.Ancestors(orgID)...)).
		And(builder.Or(builder.Eq{"org_user.org_id": orgID}, builder.Eq{"`user`.is_restricted": false}))
	sess := func() *xorm.Session {
		return db.GetEngine(ctx).Table("org_user").Join("INNER", "`user`", "`user`.id = org_user.uid").Where(cond)
	}
	total, err := sess().Count()
	if err != nil {
		return nil, 0, err
	}
	s := sess().Select("org_user.uid AS user_id, org_user.org_id AS org_id").
		OrderBy(builder.Expr("`user`.lower_name, CASE WHEN org_user.org_id = ? THEN 0 ELSE 1 END, org_user.org_id", orgID))
	if opts.PageSize > 0 {
		db.SetSessionPagination(s, &opts)
	}
	rows := make([]*MembershipRow, 0, opts.PageSize)
	if err := s.Find(&rows); err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}
