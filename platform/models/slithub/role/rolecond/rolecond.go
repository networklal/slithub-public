// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rolecond is the leaf of the role model that models/repo may import: the SQL conditions of role
// assignments (contract S29 section 3). It imports only xorm.io/builder and models/unit.
package rolecond

import (
	"gitea.dev/models/unit"

	"xorm.io/builder"
)

// ReadKeys are the predefined keys whose matrix row grants at least one read unit (every key but minimal);
// TestReadKeysMatchMatrix in models/slithub/role keeps them in step with the matrix.
var ReadKeys = []string{"guest", "planner", "reporter", "triage", "security_manager", "developer", "maintain", "owner"}

// PrincipalCond selects the assignments of user uid: rows of the user (an organisation-scope row only while the
// user is a member of that organisation, X15-04, D-136), rows of every team the user is in, and rows
// of every directory group the user was in at the last sign-in through an active source (contract S32 section 3),
// an organisation-scope directory-group row again only while the user is a member of that organisation (D-148).
func PrincipalCond(uid int64) builder.Cond {
	return builder.Or(
		builder.Eq{"slithub_role_assignment.principal_type": "user", "slithub_role_assignment.principal_id": uid}.
			And(builder.Or(
				builder.Neq{"slithub_role_assignment.target_type": "org"},
				builder.In("slithub_role_assignment.target_id", builder.Select("org_id").From("org_user").Where(builder.Eq{"uid": uid})),
			)),
		builder.Eq{"slithub_role_assignment.principal_type": "team"}.
			And(builder.In("slithub_role_assignment.principal_id", builder.Select("team_id").From("team_user").Where(builder.Eq{"uid": uid}))),
		builder.Eq{"slithub_role_assignment.principal_type": "dirgroup"}.
			And(builder.In("slithub_role_assignment.principal_id", DirGroupsOf(uid))).
			And(builder.Or(
				builder.Neq{"slithub_role_assignment.target_type": "org"},
				builder.In("slithub_role_assignment.target_id", builder.Select("org_id").From("org_user").Where(builder.Eq{"uid": uid})),
			)),
	)
}

// DirGroupsOf selects the IDs of the directory groups user uid is in through an active authentication source.
func DirGroupsOf(uid int64) *builder.Builder {
	return builder.Select("m.dirgroup_id").From("slithub_role_dirmember", "m").
		Join("INNER", "slithub_role_dirgroup g", "g.id = m.dirgroup_id").
		Where(builder.Eq{"m.user_id": uid}.And(builder.In("g.source_id", builder.Select("id").From("login_source").Where(builder.Eq{"is_active": true}))))
}

// codeReadKeys are the predefined keys whose matrix row reads code, pull requests, packages, actions and every
// unit outside the matrix (the row's access mode): Guest and Planner read none of them.
var codeReadKeys = []string{"reporter", "triage", "security_manager", "developer", "maintain", "owner"}

// UnitReadKeys are the predefined keys whose matrix row reads unit t; TypeInvalid means any unit (ReadKeys).
// TestUnitReadKeysMatchMatrix in models/slithub/role keeps them in step with the matrix.
func UnitReadKeys(t unit.Type) []string {
	switch t {
	case unit.TypeInvalid, unit.TypeIssues, unit.TypeReleases, unit.TypeWiki, unit.TypeProjects:
		return ReadKeys
	}
	return codeReadKeys
}

// ReadRoleCond selects the assignments whose role reads with one of the keys (ReadKeys or UnitReadKeys).
func ReadRoleCond(keys []string) builder.Cond {
	return builder.Or(
		builder.In("slithub_role_assignment.role_key", keys),
		builder.In("slithub_role_assignment.role_id", builder.Select("id").From("slithub_role").Where(builder.In("base_role", keys))),
	)
}

func targets(targetType string, uid int64, keys []string) *builder.Builder {
	return builder.Select("slithub_role_assignment.target_id").From("slithub_role_assignment").
		Where(builder.Eq{"slithub_role_assignment.target_type": targetType}.And(PrincipalCond(uid), ReadRoleCond(keys)))
}

// RoleRepoCond selects the repositories (column idStr) user uid reaches through a repository or organisation
// role assignment whose role grants a read unit.
func RoleRepoCond(idStr string, uid int64) builder.Cond {
	return RoleRepoUnitCond(idStr, uid, unit.TypeInvalid)
}

// RoleRepoUnitCond is RoleRepoCond for roles whose matrix row reads unit t (BR-IAM-04-001, SEC-S29b).
// Inherited roles are listed only through repo_model.listAccessCond (InheritedRoleOwnerCond below).
func RoleRepoUnitCond(idStr string, uid int64, t unit.Type) builder.Cond {
	keys := UnitReadKeys(t)
	return builder.Or(
		builder.In(idStr, targets("repo", uid, keys)),
		builder.In(idStr, builder.Select("id").From("repository").Where(builder.In("owner_id", targets("org", uid, keys)))),
	)
}

// InheritedRoleOwnerCond selects the groups (column ownerCol) below one on which user uid has a role that reads unit t,
// at most maxDepth levels of the group tree (BR-IAM-04-001). The group itself is RoleRepoUnitCond's.
// shortcut: up to 19 nested subqueries per list with a unit; a recursive CTE or a path column if lists get slow.
func InheritedRoleOwnerCond(ownerCol string, uid int64, t unit.Type, maxDepth int) builder.Cond {
	level := targets("org", uid, UnitReadKeys(t))
	conds := make([]builder.Cond, 0, maxDepth)
	for range maxDepth - 1 {
		level = builder.Select("org_id").From("slithub_group_tree").Where(builder.In("parent_id", level))
		conds = append(conds, builder.In(ownerCol, level))
	}
	if len(conds) == 0 {
		return builder.Expr("1 = 0")
	}
	return builder.Or(conds...)
}
