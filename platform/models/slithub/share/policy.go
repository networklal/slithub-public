// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"context"
	"time"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// SharePolicy is the "prevent sharing" setting of an organisation (BR-ORG-02-027 #2).
type SharePolicy struct {
	OrgID          int64 `xorm:"pk"`
	PreventSharing bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy      int64
	UpdatedUnix    int64
}

// TableName is the slithub table.
func (SharePolicy) TableName() string { return "slithub_share_policy" }

// PreventSharing reports whether the organisation itself prevents sharing.
func PreventSharing(ctx context.Context, orgID int64) (bool, error) {
	p := new(SharePolicy)
	has, err := db.GetEngine(ctx).ID(orgID).Get(p)
	return has && p.PreventSharing, err
}

// PreventingOrg is the first of orgIDs that prevents sharing, 0 when none.
func PreventingOrg(ctx context.Context, orgIDs []int64) (int64, error) {
	rows := make([]*SharePolicy, 0)
	if err := db.GetEngine(ctx).Where(builder.In("org_id", orgIDs).And(builder.Eq{"prevent_sharing": true})).Find(&rows); err != nil {
		return 0, err
	}
	for _, id := range orgIDs {
		for _, r := range rows {
			if r.OrgID == id {
				return id, nil
			}
		}
	}
	return 0, nil
}

// SetPolicy upserts the policy row of an organisation.
func SetPolicy(ctx context.Context, orgID int64, on bool, by int64) error {
	p := &SharePolicy{OrgID: orgID, PreventSharing: on, UpdatedBy: by, UpdatedUnix: time.Now().Unix()}
	n, err := db.GetEngine(ctx).ID(orgID).Cols("prevent_sharing", "updated_by", "updated_unix").Update(p)
	if err != nil || n > 0 {
		return err
	}
	has, err := db.GetEngine(ctx).ID(orgID).Exist(new(SharePolicy))
	if err != nil || has {
		return err
	}
	return db.Insert(ctx, p)
}
