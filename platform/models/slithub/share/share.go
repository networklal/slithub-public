// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package share holds pending invitations, access expiries, group shares and the share policy (contract S31,
// BR-ORG-02-005, BR-ORG-02-027).
package share

import (
	"context"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	slithub_role_model "gitea.dev/models/slithub/role"

	"xorm.io/builder"
)

// Kinds of invitations, expiries and shares.
const (
	KindTeam  = "team"
	KindRepo  = "repo"
	KindGroup = "group"
)

// Share gives the members of a receiving group (GroupID) at most MaxRole on a repository or a group.
type Share struct {
	ID          int64  `xorm:"pk autoincr"`
	Kind        string `xorm:"VARCHAR(8) NOT NULL UNIQUE(s)"`
	TargetID    int64  `xorm:"NOT NULL UNIQUE(s)"`
	GroupID     int64  `xorm:"NOT NULL UNIQUE(s) INDEX(g)"`
	MaxRole     string `xorm:"VARCHAR(64) NOT NULL"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy   int64
	CreatedUnix int64
}

// TableName is the slithub table.
func (Share) TableName() string { return "slithub_share" }

func init() {
	db.RegisterModel(new(Share))
	db.RegisterModel(new(Invitation))
	db.RegisterModel(new(AccessExpiry))
	db.RegisterModel(new(SharePolicy))
	slithub_role_model.RegisterExtraRoles(RolesFor)
	erasure.RegisterActorColumn("slithub_invitation", "inviter_id")
	erasure.RegisterActorColumn("slithub_access_expiry", "created_by")
	erasure.RegisterActorColumn("slithub_share", "created_by")
	erasure.RegisterActorColumn("slithub_share_policy", "updated_by")
	erasure.RegisterCleaner("slithub_access_expiry", func(ctx context.Context, userID int64) (int64, error) {
		return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(AccessExpiry))
	})
}

// activeCond keeps unexpired rows of a table with expires_unix (0 = no expiry).
func activeCond(col string) builder.Cond {
	return builder.Or(builder.Eq{col: 0}, builder.Gt{col: time.Now().Unix()})
}

// ActiveShares lists the unexpired shares of one kind on the targets.
func ActiveShares(ctx context.Context, kind string, targets ...int64) ([]*Share, error) {
	rows := make([]*Share, 0)
	if len(targets) == 0 {
		return rows, nil
	}
	return rows, db.GetEngine(ctx).Where(builder.Eq{"kind": kind}.And(builder.In("target_id", targets)).And(activeCond("expires_unix"))).
		OrderBy("id").Find(&rows)
}

// ListShares lists every share of one object.
func ListShares(ctx context.Context, kind string, targetID int64) ([]*Share, error) {
	rows := make([]*Share, 0)
	return rows, db.GetEngine(ctx).Where("kind = ? AND target_id = ?", kind, targetID).OrderBy("id").Find(&rows)
}

// ListReceived lists the shares a group received.
func ListReceived(ctx context.Context, groupID int64) ([]*Share, error) {
	rows := make([]*Share, 0)
	return rows, db.GetEngine(ctx).Where("group_id = ?", groupID).OrderBy("id").Find(&rows)
}

// GetShare returns the share of one object with one group, nil when none.
func GetShare(ctx context.Context, kind string, targetID, groupID int64) (*Share, error) {
	s := new(Share)
	has, err := db.GetEngine(ctx).Where("kind = ? AND target_id = ? AND group_id = ?", kind, targetID, groupID).Get(s)
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// SaveShare inserts s, or updates max_role and expiry when s.ID is set.
func SaveShare(ctx context.Context, s *Share) error {
	if s.ID > 0 {
		_, err := db.GetEngine(ctx).ID(s.ID).Cols("max_role", "expires_unix").Update(s)
		return err
	}
	return db.Insert(ctx, s)
}

// DeleteShareByID removes one share.
func DeleteShareByID(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Share))
	return err
}

// ExpiredShares lists shares whose expiry passed.
func ExpiredShares(ctx context.Context) ([]*Share, error) {
	rows := make([]*Share, 0)
	return rows, db.GetEngine(ctx).Where(builder.Gt{"expires_unix": 0}.And(builder.Lte{"expires_unix": time.Now().Unix()})).Find(&rows)
}

// SharesOfOrgs lists the shares whose object is one of the groups or a repository owned by one of them.
func SharesOfOrgs(ctx context.Context, orgIDs []int64) ([]*Share, error) {
	rows := make([]*Share, 0)
	if len(orgIDs) == 0 {
		return rows, nil
	}
	cond := builder.Or(
		builder.Eq{"kind": KindGroup}.And(builder.In("target_id", orgIDs)),
		builder.Eq{"kind": KindRepo}.And(builder.In("target_id", builder.Select("id").From("repository").Where(builder.In("owner_id", orgIDs)))),
	)
	return rows, db.GetEngine(ctx).Where(cond).OrderBy("id").Find(&rows)
}

// DeleteRepoRows deletes the shares, invitations (with their token hashes) and access expiries of a repository; the
// purge of the repository calls it (contract X16b item 4, Reading D-9).
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where(builder.Eq{"kind": KindRepo, "target_id": repoID}).Delete(new(Share)); err != nil {
		return err
	}
	if _, err := e.Where(builder.Eq{"kind": KindRepo, "repo_id": repoID}).Delete(new(Invitation)); err != nil {
		return err
	}
	_, err := e.Where(builder.Eq{"kind": KindRepo, "target_id": repoID}).Delete(new(AccessExpiry))
	return err
}
