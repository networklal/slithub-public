// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repovisibility stores the internal visibility level of repositories and answers who it admits
// (contract W18-REPO01b D1, D2; BR-REPO-01-029). models/repo and models/perm/access call it, so it imports neither.
package repovisibility

import (
	"context"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Level is a repository visibility level.
type Level string

const (
	Private  Level = "private"
	Internal Level = "internal"
	Public   Level = "public"
)

// Rank orders the levels, private lowest; 0 is no level.
func (l Level) Rank() int {
	switch l {
	case Private:
		return 1
	case Internal:
		return 2
	case Public:
		return 3
	}
	return 0
}

// RepoVisibility marks a non-private repository as internal. Only internal is written.
type RepoVisibility struct {
	RepoID      int64              `xorm:"pk"`
	Level       string             `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

// TableName names the table.
func (RepoVisibility) TableName() string { return "slithub_repo_visibility" }

func init() {
	db.RegisterModel(new(RepoVisibility))
}

// Stored reports whether the repository has the internal row.
func Stored(ctx context.Context, repoID int64) (bool, error) {
	return db.GetEngine(ctx).Where("repo_id = ?", repoID).Exist(new(RepoVisibility))
}

// SetInternal writes or removes the internal row.
func SetInternal(ctx context.Context, repoID int64, on bool) error {
	if err := DeleteRepoRows(ctx, repoID); err != nil || !on {
		return err
	}
	return db.Insert(ctx, &RepoVisibility{RepoID: repoID, Level: string(Internal), UpdatedUnix: timeutil.TimeStampNow()})
}

// DeleteRepoRows removes the rows of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(RepoVisibility))
	return err
}

// Ceiling is the most open level the repositories of an owner can have.
func Ceiling(owner structs.VisibleType) Level {
	switch owner {
	case structs.VisibleTypePublic:
		return Public
	case structs.VisibleTypeLimited:
		return Internal
	}
	return Private
}

// Effective is the lower of the stored level and the owner's ceiling.
func Effective(isPrivate, internalRow bool, owner structs.VisibleType) Level {
	stored := Public
	if isPrivate {
		stored = Private
	} else if internalRow {
		stored = Internal
	}
	if c := Ceiling(owner); c.Rank() < stored.Rank() {
		return c
	}
	return stored
}

// Of reads the effective level of a repository.
func Of(ctx context.Context, repoID int64, isPrivate bool, owner structs.VisibleType) (Level, error) {
	internal := false
	if !isPrivate {
		var err error
		if internal, err = Stored(ctx, repoID); err != nil {
			return "", err
		}
	}
	return Effective(isPrivate, internal, owner), nil
}

// HiddenFrom reports that the repository is internal and user gets nothing from that: anonymous, a system user such
// as the Actions bot (A-357 B1) or a restricted account. Explicit grants still count for them.
func HiddenFrom(ctx context.Context, repoID int64, isPrivate bool, user *user_model.User) (bool, error) {
	if isPrivate || (user != nil && user.ID > 0 && !user.IsRestricted) {
		return false, nil
	}
	return Stored(ctx, repoID)
}

func rows() *builder.Builder {
	return builder.Select("repo_id").From("slithub_repo_visibility")
}

// ExcludeInternal leaves out the internal repositories by the repository ID column col.
func ExcludeInternal(col string) builder.Cond { return builder.NotIn(col, rows()) }

// IncludeInternal selects the internal repositories by the repository ID column col.
func IncludeInternal(col string) builder.Cond { return builder.In(col, rows()) }

// ListExclusion is ExcludeInternal for the repository table.
func ListExclusion() builder.Cond { return ExcludeInternal("`repository`.id") }

// CeilingError is the refusal T1: an organisation or group cannot hold a repository more open than itself.
func CeilingError(owner *user_model.User, target Level) error {
	if !owner.IsOrganization() || target.Rank() <= Ceiling(owner.Visibility).Rank() {
		return nil
	}
	return util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule group_ceiling: %s is %s, so its repositories cannot be %s",
		owner.Name, Ceiling(owner.Visibility), target)
}

// CheckNew refuses a new repository that would be more open than its group (D5). A fork follows the fork rule.
func CheckNew(owner *user_model.User, isPrivate, isFork bool) error {
	if isFork || isPrivate {
		return nil
	}
	// "not private" under a limited owner means internal (D4)
	target := Public
	if owner.Visibility == structs.VisibleTypeLimited {
		target = Internal
	}
	return CeilingError(owner, target)
}

// RecordNew writes the row of a new non-fork, non-private repository of a limited owner, so it stays internal when
// the group opens later (D4).
func RecordNew(ctx context.Context, owner *user_model.User, repoID int64, isPrivate, isFork bool) error {
	if isFork || isPrivate || owner.Visibility != structs.VisibleTypeLimited {
		return nil
	}
	return SetInternal(ctx, repoID, true)
}
