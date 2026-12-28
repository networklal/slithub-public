// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"slices"
	"strings"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/log"

	"xorm.io/builder"
)

// DirGroup is a directory group (authentication source, group name) used as a role principal (contract S32
// section 3, BR-IAM-04-016).
type DirGroup struct {
	ID          int64  `xorm:"pk autoincr"`
	SourceID    int64  `xorm:"NOT NULL UNIQUE(s) INDEX"`
	LowerName   string `xorm:"VARCHAR(255) NOT NULL UNIQUE(s)"`
	Name        string `xorm:"VARCHAR(255) NOT NULL"`
	CreatedBy   int64
	CreatedUnix int64
}

func (DirGroup) TableName() string { return "slithub_role_dirgroup" }

// DirMember records that a user was in a directory group at the last sign-in through its source.
type DirMember struct {
	ID         int64 `xorm:"pk autoincr"`
	DirgroupID int64 `xorm:"NOT NULL UNIQUE(m) INDEX"`
	UserID     int64 `xorm:"NOT NULL UNIQUE(m) INDEX"`
	SyncedUnix int64
}

func (DirMember) TableName() string { return "slithub_role_dirmember" }

func init() {
	db.RegisterModel(new(DirGroup))
	db.RegisterModel(new(DirMember))
	erasure.RegisterCleaner("slithub_role_dirmember", func(ctx context.Context, uid int64) (int64, error) {
		return db.GetEngine(ctx).Where(builder.Eq{"user_id": uid}).Delete(new(DirMember))
	})
	erasure.RegisterActorColumn("slithub_role_dirgroup", "created_by")
}

// GetOrCreateDirGroup returns the directory group of the source with the name (case-insensitive), creating it.
func GetOrCreateDirGroup(ctx context.Context, sourceID int64, name string, by int64) (*DirGroup, error) {
	g := new(DirGroup)
	has, err := db.GetEngine(ctx).Where(builder.Eq{"source_id": sourceID, "lower_name": strings.ToLower(name)}).Get(g)
	if err != nil || has {
		return g, err
	}
	g = &DirGroup{SourceID: sourceID, Name: name, LowerName: strings.ToLower(name), CreatedBy: by, CreatedUnix: time.Now().Unix()}
	return g, db.Insert(ctx, g)
}

// GetDirGroup returns the directory group with id, nil when absent.
func GetDirGroup(ctx context.Context, id int64) (*DirGroup, error) {
	g := new(DirGroup)
	has, err := db.GetEngine(ctx).ID(id).Get(g)
	if err != nil || !has {
		return nil, err
	}
	return g, nil
}

// DeleteDirGroupIfUnused deletes the group and its member rows when no assignment names it.
func DeleteDirGroupIfUnused(ctx context.Context, id int64) error {
	used, err := db.GetEngine(ctx).Where(builder.Eq{"principal_type": PrincipalDirGroup, "principal_id": id}).Exist(new(Assignment))
	if err != nil || used {
		return err
	}
	if _, err := db.GetEngine(ctx).Where(builder.Eq{"dirgroup_id": id}).Delete(new(DirMember)); err != nil {
		return err
	}
	_, err = db.GetEngine(ctx).ID(id).Delete(new(DirGroup))
	return err
}

// SourceHasMap reports whether a directory group of the source is named by an assignment (false on error, logged).
func SourceHasMap(ctx context.Context, sourceID int64) bool {
	ok, err := db.GetEngine(ctx).Table("slithub_role_assignment").Where(builder.Eq{"principal_type": PrincipalDirGroup}.
		And(builder.In("principal_id", builder.Select("id").From("slithub_role_dirgroup").Where(builder.Eq{"source_id": sourceID})))).Exist()
	if err != nil {
		log.Error("slithub role: SourceHasMap(%d): %v", sourceID, err)
		return false
	}
	return ok
}

// MappedGroups lists the directory groups of the source that an assignment names.
func MappedGroups(ctx context.Context, sourceID int64) ([]*DirGroup, error) {
	rows := make([]*DirGroup, 0)
	return rows, db.GetEngine(ctx).Where(builder.Eq{"source_id": sourceID}.
		And(builder.In("id", builder.Select("principal_id").From("slithub_role_assignment").Where(builder.Eq{"principal_type": PrincipalDirGroup})))).
		OrderBy("lower_name").Find(&rows)
}

// SetDirMembers replaces the user's member rows of the source's groups with the groups named by lowerNames; it
// returns the sorted lower names before and after.
func SetDirMembers(ctx context.Context, uid, sourceID int64, lowerNames []string) (before, after []string, err error) {
	var cur []*DirGroup
	if err := db.GetEngine(ctx).Where(builder.Eq{"source_id": sourceID}.
		And(builder.In("id", builder.Select("dirgroup_id").From("slithub_role_dirmember").Where(builder.Eq{"user_id": uid})))).Find(&cur); err != nil {
		return nil, nil, err
	}
	before = make([]string, 0, len(cur))
	ids := make([]int64, 0, len(cur))
	for _, g := range cur {
		before = append(before, g.LowerName)
		ids = append(ids, g.ID)
	}
	slices.Sort(before)
	var next []*DirGroup
	if len(lowerNames) > 0 {
		if err := db.GetEngine(ctx).Where(builder.Eq{"source_id": sourceID}.And(builder.In("lower_name", lowerNames))).Find(&next); err != nil {
			return nil, nil, err
		}
	}
	after = make([]string, 0, len(next))
	for _, g := range next {
		after = append(after, g.LowerName)
	}
	slices.Sort(after)
	if slices.Equal(before, after) {
		return before, after, nil
	}
	if len(ids) > 0 {
		if _, err := db.GetEngine(ctx).Where(builder.Eq{"user_id": uid}.And(builder.In("dirgroup_id", ids))).Delete(new(DirMember)); err != nil {
			return nil, nil, err
		}
	}
	now := time.Now().Unix()
	for _, g := range next {
		if err := db.Insert(ctx, &DirMember{DirgroupID: g.ID, UserID: uid, SyncedUnix: now}); err != nil {
			return nil, nil, err
		}
	}
	return before, after, nil
}
