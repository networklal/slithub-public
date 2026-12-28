// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package placeholder stores the placeholder identities of imported activity and their reassignments
// (contract W18-MIG04a D1, D2, BR-MIG-04-001, -007, -009). A placeholder is a user of type UserTypeRemoteUser.
package placeholder

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// States of a reassignment (RM-16).
const (
	StatePending   = "pending"
	StateCompleted = "completed"
	StateRejected  = "rejected"
	StateRevoked   = "revoked"
	StateCancelled = "cancelled"
)

// Placeholder is the side row of a placeholder account: one per top-level organisation, source and source user.
type Placeholder struct {
	ID                int64              `xorm:"pk autoincr"`
	UserID            int64              `xorm:"UNIQUE NOT NULL"`
	TopOrgID          int64              `xorm:"UNIQUE(source) NOT NULL"`
	SourceHost        string             `xorm:"VARCHAR(512) UNIQUE(source) NOT NULL"`
	SourceUserID      int64              `xorm:"UNIQUE(source) NOT NULL"`
	SourceUsername    string             `xorm:"VARCHAR(255) NOT NULL"`
	SourceDisplayName string             `xorm:"VARCHAR(255) NOT NULL"`
	ImportType        string             `xorm:"VARCHAR(32) NOT NULL"`
	CreatedUnix       timeutil.TimeStamp `xorm:"NOT NULL"`
}

// TableName names the table.
func (Placeholder) TableName() string { return "slithub_placeholder" }

// Membership records a source repository membership; it grants nothing (RM-4, RM-5).
type Membership struct {
	ID            int64              `xorm:"pk autoincr"`
	PlaceholderID int64              `xorm:"UNIQUE(member) NOT NULL"`
	RepoID        int64              `xorm:"UNIQUE(member) NOT NULL"`
	AccessMode    int                `xorm:"NOT NULL"`
	CreatedUnix   timeutil.TimeStamp `xorm:"NOT NULL"`
}

// TableName names the table.
func (Membership) TableName() string { return "slithub_placeholder_membership" }

// Reassignment is a request to move a placeholder's activity to a user. The two guard columns are set only while the
// state is pending or completed, so that their unique indexes hold RM-12 under concurrent requests.
type Reassignment struct {
	ID                int64              `xorm:"pk autoincr"`
	PlaceholderID     int64              `xorm:"INDEX NOT NULL"`
	TopOrgID          int64              `xorm:"INDEX NOT NULL"`
	SourceHost        string             `xorm:"VARCHAR(512) NOT NULL"`
	TargetID          int64              `xorm:"INDEX NOT NULL"`
	RequestedBy       int64              `xorm:"NOT NULL"`
	State             string             `xorm:"VARCHAR(16) NOT NULL"`
	Reported          bool               `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix       timeutil.TimeStamp `xorm:"NOT NULL"`
	UpdatedUnix       timeutil.TimeStamp `xorm:"NOT NULL"`
	ActivePlaceholder *int64             `xorm:"UNIQUE NULL"`
	ActiveTarget      *string            `xorm:"VARCHAR(600) UNIQUE NULL"`
}

// TableName names the table.
func (Reassignment) TableName() string { return "slithub_placeholder_reassignment" }

func init() {
	db.RegisterModel(new(Placeholder))
	db.RegisterModel(new(Membership))
	db.RegisterModel(new(Reassignment))
	erasure.RegisterCleaner("slithub_placeholder", deletePlaceholderRows)
	erasure.RegisterCleaner("slithub_placeholder_reassignment", deleteTargetRows)
	erasure.RegisterActorColumn("slithub_placeholder_reassignment", "requested_by")
}

// deletePlaceholderRows deletes the rows of the placeholder whose account is userID.
func deletePlaceholderRows(ctx context.Context, userID int64) (int64, error) {
	e := db.GetEngine(ctx)
	row := &Placeholder{}
	has, err := e.Where("user_id = ?", userID).Get(row)
	if err != nil || !has {
		return 0, err
	}
	if _, err := e.Where("placeholder_id = ?", row.ID).Delete(new(Membership)); err != nil {
		return 0, err
	}
	if _, err := e.Where("placeholder_id = ?", row.ID).Delete(new(Reassignment)); err != nil {
		return 0, err
	}
	return e.Where("id = ?", row.ID).Delete(new(Placeholder))
}

func deleteTargetRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("target_id = ?", userID).Delete(new(Reassignment))
}

// AccountsOf returns the placeholder accounts of one source user of host, over all organisations (contract W19-CLEAN
// part A). source_host is host and path, so only its part before the first slash is compared.
func AccountsOf(ctx context.Context, importType, host string, sourceID int64) ([]int64, error) {
	var rows []*Placeholder
	if err := db.GetEngine(ctx).Where("import_type = ? AND source_user_id = ?", importType, sourceID).Asc("user_id").Find(&rows); err != nil {
		return nil, err
	}
	var ids []int64
	for _, row := range rows {
		if rowHost, _, _ := strings.Cut(row.SourceHost, "/"); strings.EqualFold(rowHost, host) {
			ids = append(ids, row.UserID)
		}
	}
	return ids, nil
}

// AccountsAcceptedBy returns the placeholder accounts that the user accepted as himself; a revoked reassignment was
// accepted before.
func AccountsAcceptedBy(ctx context.Context, userID int64) ([]int64, error) {
	accepted := builder.Select("placeholder_id").From("slithub_placeholder_reassignment").
		Where(builder.Eq{"target_id": userID}.And(builder.In("state", StateCompleted, StateRevoked)))
	var ids []int64
	return ids, db.GetEngine(ctx).Table("slithub_placeholder").Where(builder.In("id", accepted)).Cols("user_id").Asc("user_id").Find(&ids)
}

// OrphanAccounts returns the placeholder accounts whose top-level organisation is gone and that are the author of
// nothing (BR-ORG-01-028). No deletion removes rows of review, so only a review of a living issue counts.
func OrphanAccounts(ctx context.Context) ([]int64, error) {
	var ids []int64
	return ids, db.GetEngine(ctx).SQL("SELECT p.user_id FROM slithub_placeholder p" +
		" WHERE EXISTS (SELECT 1 FROM `user` u WHERE u.id = p.user_id)" +
		" AND NOT EXISTS (SELECT 1 FROM `user` o WHERE o.id = p.top_org_id)" +
		" AND NOT EXISTS (SELECT 1 FROM issue WHERE issue.poster_id = p.user_id)" +
		" AND NOT EXISTS (SELECT 1 FROM comment WHERE comment.poster_id = p.user_id)" +
		" AND NOT EXISTS (SELECT 1 FROM `release` r WHERE r.publisher_id = p.user_id)" +
		" AND NOT EXISTS (SELECT 1 FROM reaction WHERE reaction.user_id = p.user_id)" +
		" AND NOT EXISTS (SELECT 1 FROM review WHERE review.reviewer_id = p.user_id AND EXISTS (SELECT 1 FROM issue WHERE issue.id = review.issue_id))" +
		" ORDER BY p.user_id").Find(&ids)
}

// IsAccount reports whether u is a placeholder account. Nothing else in this build creates UserTypeRemoteUser; a
// later federation feature must revisit this (D1).
func IsAccount(u *user_model.User) bool { return u != nil && u.Type == user_model.UserTypeRemoteUser }

// MayJoin refuses a membership, repository access or ownership for a placeholder (RM-8).
func MayJoin(u *user_model.User) error {
	if !IsAccount(u) {
		return nil
	}
	return util.ErrorWrap(util.ErrPermissionDenied, "placeholder %s cannot hold memberships or repository access (rule placeholder_no_access)", u.Name)
}
