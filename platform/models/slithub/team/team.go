// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package team holds the slithub side tables of teams (contract S14 section 3): team maintainers, parent links
// and per-user all-repository roles, plus the permission extension the upstream permission computation calls.
// models/perm/access imports it, so it never imports models/perm/access.
package team

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// TeamMaintainer marks a team member as maintainer of the team (BR-IAM-04-027).
type TeamMaintainer struct {
	ID          int64              `xorm:"pk autoincr"`
	TeamID      int64              `xorm:"UNIQUE(tm) NOT NULL"`
	UID         int64              `xorm:"UNIQUE(tm) INDEX NOT NULL"`
	OrgID       int64              `xorm:"INDEX NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (TeamMaintainer) TableName() string { return "slithub_team_maintainer" }

func init() {
	db.RegisterModel(new(TeamMaintainer))
	db.RegisterModel(new(TeamParent))
	db.RegisterModel(new(OrgRepoRole))
	erasure.RegisterCleaner("slithub_team_maintainer", func(ctx context.Context, uid int64) (int64, error) {
		return db.GetEngine(ctx).Where("uid = ?", uid).Delete(new(TeamMaintainer))
	})
	erasure.RegisterCleaner("slithub_org_repo_role", func(ctx context.Context, uid int64) (int64, error) {
		return db.GetEngine(ctx).Where("uid = ?", uid).Delete(new(OrgRepoRole))
	})
	erasure.RegisterActorColumn("slithub_org_repo_role", "updated_by") // X8-23, A-99
}

// IsMaintainer reports whether uid maintains the team.
func IsMaintainer(ctx context.Context, teamID, uid int64) (bool, error) {
	return db.GetEngine(ctx).Where("team_id = ? AND uid = ?", teamID, uid).Exist(new(TeamMaintainer))
}

// MaintainerIDs lists the user IDs maintaining the team.
func MaintainerIDs(ctx context.Context, teamID int64) ([]int64, error) {
	ids := make([]int64, 0)
	return ids, db.GetEngine(ctx).Table("slithub_team_maintainer").Where("team_id = ?", teamID).Cols("uid").Find(&ids)
}

// ListMaintainerUsers lists the maintainers of the team ordered by name, paged in SQL, with the total count.
func ListMaintainerUsers(ctx context.Context, teamID int64, opts db.ListOptions) ([]*user_model.User, int64, error) {
	cond := builder.In("id", builder.Select("uid").From("slithub_team_maintainer").Where(builder.Eq{"team_id": teamID}))
	sess := db.GetEngine(ctx).Where(cond).OrderBy("lower_name")
	if !opts.ListAll {
		db.SetSessionPagination(sess, &opts)
	}
	users := make([]*user_model.User, 0)
	total, err := sess.FindAndCount(&users)
	return users, total, err
}

// SetMaintainer adds (on) or removes the maintainer row; changed is false when nothing had to change.
func SetMaintainer(ctx context.Context, teamID, orgID, uid int64, on bool) (bool, error) {
	has, err := IsMaintainer(ctx, teamID, uid)
	if err != nil || has == on {
		return false, err
	}
	if on {
		return true, db.Insert(ctx, &TeamMaintainer{TeamID: teamID, UID: uid, OrgID: orgID})
	}
	_, err = db.GetEngine(ctx).Where("team_id = ? AND uid = ?", teamID, uid).Delete(new(TeamMaintainer))
	return true, err
}

// DeleteTeamRows removes the side rows of a deleted team; its children become top-level.
func DeleteTeamRows(ctx context.Context, teamID int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("team_id = ?", teamID).Delete(new(TeamMaintainer)); err != nil {
		return err
	}
	_, err := e.Where("team_id = ? OR parent_id = ?", teamID, teamID).Delete(new(TeamParent))
	return err
}

// MaintainerTeamIDs lists the IDs of the teams of orgID that uid maintains.
func MaintainerTeamIDs(ctx context.Context, orgID, uid int64) ([]int64, error) {
	ids := make([]int64, 0)
	return ids, db.GetEngine(ctx).Table("slithub_team_maintainer").Where("org_id = ? AND uid = ?", orgID, uid).Cols("team_id").Find(&ids)
}

// DeleteOrgRows removes every side row of a deleted organisation (X8-24; the S11 purge included).
func DeleteOrgRows(ctx context.Context, orgID int64) error {
	e := db.GetEngine(ctx)
	for _, bean := range []any{new(TeamMaintainer), new(TeamParent), new(OrgRepoRole)} {
		if _, err := e.Where("org_id = ?", orgID).Delete(bean); err != nil {
			return err
		}
	}
	return nil
}

// DeleteMemberRows removes the maintainer row of a user leaving the team.
func DeleteMemberRows(ctx context.Context, teamID, uid int64) error {
	_, err := db.GetEngine(ctx).Where("team_id = ? AND uid = ?", teamID, uid).Delete(new(TeamMaintainer))
	return err
}

// DeleteOrgUserRows removes the maintainer rows and the all-repository role of a user leaving the organisation.
func DeleteOrgUserRows(ctx context.Context, orgID, uid int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("org_id = ? AND uid = ?", orgID, uid).Delete(new(TeamMaintainer)); err != nil {
		return err
	}
	_, err := e.Where("org_id = ? AND uid = ?", orgID, uid).Delete(new(OrgRepoRole))
	return err
}
