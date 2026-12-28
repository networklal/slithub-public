// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Assignment gives a principal (user or team) one role on a target (organisation or repository).
type Assignment struct {
	ID            int64  `xorm:"pk autoincr"`
	TargetType    string `xorm:"VARCHAR(10) NOT NULL UNIQUE(a) INDEX(t)"`
	TargetID      int64  `xorm:"NOT NULL UNIQUE(a) INDEX(t)"`
	PrincipalType string `xorm:"VARCHAR(10) NOT NULL UNIQUE(a) INDEX(p)"`
	PrincipalID   int64  `xorm:"NOT NULL UNIQUE(a) INDEX(p)"`
	RoleKey       string `xorm:"VARCHAR(20) NOT NULL DEFAULT ''"`
	RoleID        int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	CreatedBy     int64
	CreatedUnix   timeutil.TimeStamp `xorm:"created"`
}

func (Assignment) TableName() string { return "slithub_role_assignment" }

func assignmentCond(targetType string, targetID int64, principalType string, principalID int64) builder.Cond {
	return builder.Eq{"target_type": targetType, "target_id": targetID, "principal_type": principalType, "principal_id": principalID}
}

// GetAssignment returns the assignment of the principal at the target, nil when absent.
func GetAssignment(ctx context.Context, targetType string, targetID int64, principalType string, principalID int64) (*Assignment, error) {
	a := new(Assignment)
	has, err := db.GetEngine(ctx).Where(assignmentCond(targetType, targetID, principalType, principalID)).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// SetAssignment inserts or replaces the principal's role at the target and returns the previous row (nil if none).
func SetAssignment(ctx context.Context, a *Assignment) (*Assignment, error) {
	prev, err := GetAssignment(ctx, a.TargetType, a.TargetID, a.PrincipalType, a.PrincipalID)
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, db.Insert(ctx, a)
	}
	a.ID = prev.ID
	a.CreatedUnix = timeutil.TimeStampNow() // a group role counts only when assigned after its share was made
	_, err = db.GetEngine(ctx).ID(prev.ID).Cols("role_key", "role_id", "created_by", "created_unix").Update(a)
	return prev, err
}

// DeleteAssignment removes the principal's role at the target and returns the removed row (nil if none).
func DeleteAssignment(ctx context.Context, targetType string, targetID int64, principalType string, principalID int64) (*Assignment, error) {
	prev, err := GetAssignment(ctx, targetType, targetID, principalType, principalID)
	if err != nil || prev == nil {
		return nil, err
	}
	_, err = db.GetEngine(ctx).ID(prev.ID).Delete(new(Assignment))
	return prev, err
}

// ListAssignments lists the assignments of a target.
func ListAssignments(ctx context.Context, targetType string, targetID int64) ([]*Assignment, error) {
	rows := make([]*Assignment, 0)
	return rows, db.GetEngine(ctx).Where(builder.Eq{"target_type": targetType, "target_id": targetID}).OrderBy("id").Find(&rows)
}

// ListPrincipalAssignments lists the assignments of a principal.
func ListPrincipalAssignments(ctx context.Context, principalType string, principalID int64) ([]*Assignment, error) {
	rows := make([]*Assignment, 0)
	return rows, db.GetEngine(ctx).Where(builder.Eq{"principal_type": principalType, "principal_id": principalID}).OrderBy("id").Find(&rows)
}

// DeleteTargetRows deletes the assignments of a deleted organisation or repository and the custom roles defined
// there with their assignments, in the caller's transaction.
func DeleteTargetRows(ctx context.Context, targetType string, id int64) error {
	if _, err := db.GetEngine(ctx).Where(builder.Eq{"target_type": targetType, "target_id": id}).Delete(new(Assignment)); err != nil {
		return err
	}
	_, err := DeleteScopeRoles(ctx, targetType, id)
	return err
}

// DeleteTransferRows deletes and returns the repository assignments that belong to the old owner of a transferred
// repository: every team and directory-group row, and every row whatever its principal that carries an organisation
// role of the old owner, which its owners could still widen (BR-IAM-04-016).
func DeleteTransferRows(ctx context.Context, repoID, oldOwnerID int64) ([]*Assignment, error) {
	cond := builder.Eq{"target_type": ScopeRepo, "target_id": repoID}.And(builder.Or(
		builder.In("principal_type", PrincipalTeam, PrincipalDirGroup),
		builder.In("role_id", builder.Select("id").From("slithub_role").Where(builder.Eq{"scope": ScopeOrg, "owner_id": oldOwnerID})),
	))
	rows := make([]*Assignment, 0)
	if err := db.GetEngine(ctx).Where(cond).OrderBy("id").Find(&rows); err != nil || len(rows) == 0 {
		return rows, err
	}
	_, err := db.GetEngine(ctx).Where(cond).Delete(new(Assignment))
	return rows, err
}

// DeleteTeamRows deletes the assignments of a deleted team and returns them.
func DeleteTeamRows(ctx context.Context, teamID int64) ([]*Assignment, error) {
	rows, err := ListPrincipalAssignments(ctx, PrincipalTeam, teamID)
	if err != nil || len(rows) == 0 {
		return rows, err
	}
	_, err = db.GetEngine(ctx).Where(builder.Eq{"principal_type": PrincipalTeam, "principal_id": teamID}).Delete(new(Assignment))
	return rows, err
}

// DeleteOrgUserRows deletes the organisation-scope user rows of uid on organisation orgID and returns them, in the
// caller's transaction (X15-04, D-136: leaving the organisation ends the roles it granted at organisation scope).
func DeleteOrgUserRows(ctx context.Context, orgID, uid int64) ([]*Assignment, error) {
	cond := builder.Eq{"principal_type": PrincipalUser, "principal_id": uid, "target_type": ScopeOrg, "target_id": orgID}
	rows := make([]*Assignment, 0)
	if err := db.GetEngine(ctx).Where(cond).OrderBy("id").Find(&rows); err != nil || len(rows) == 0 {
		return rows, err
	}
	_, err := db.GetEngine(ctx).Where(cond).Delete(new(Assignment))
	return rows, err
}

// ListRoleAssignments lists the assignments of one role (a predefined key, or a custom role ID) whose target
// matches targets, ordered by target then principal and paged (contract S32 section 4.1).
func ListRoleAssignments(ctx context.Context, key string, roleID int64, targets builder.Cond, opts db.ListOptions) ([]*Assignment, int64, error) {
	cond := builder.Eq{"role_id": roleID}.And(targets)
	if roleID == 0 {
		cond = builder.Eq{"role_id": 0, "role_key": key}.And(targets)
	}
	sess := db.GetEngine(ctx).Where(cond).OrderBy("target_type, target_id, principal_type, principal_id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	rows := make([]*Assignment, 0)
	total, err := sess.FindAndCount(&rows)
	return rows, total, err
}

// GetAssignmentByID returns the assignment with id, nil when absent.
func GetAssignmentByID(ctx context.Context, id int64) (*Assignment, error) {
	a := new(Assignment)
	has, err := db.GetEngine(ctx).ID(id).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// DeleteAssignmentByID removes one assignment row.
func DeleteAssignmentByID(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Assignment))
	return err
}
