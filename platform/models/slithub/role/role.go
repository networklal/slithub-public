// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package role holds the predefined role matrix, custom roles, role assignments and the role resolver the
// upstream permission computation calls (contract S29 sections 2 and 3). models/perm/access imports it, so it
// never imports models/perm/access; models/repo imports only the leaf package rolecond.
package role

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Role scopes and assignment target and principal types.
const (
	ScopeInstance = "instance"
	ScopeOrg      = "org"
	ScopeRepo     = "repo"

	PrincipalUser     = "user"
	PrincipalTeam     = "team"
	PrincipalGroup    = "group"    // the receiving group of an S31 share (contract S32 section 2)
	PrincipalDirGroup = "dirgroup" // a directory group of an LDAP or SAML source (contract S32 section 2)
)

// ErrRoleNotExist is a role that does not exist or is not visible.
var ErrRoleNotExist = util.ErrorWrap(util.ErrNotExist, "role not found")

// Role is a custom role (BR-IAM-04-013): a base predefined role plus extra permissions, defined at one scope.
type Role struct {
	ID          int64  `xorm:"pk autoincr"`
	Scope       string `xorm:"VARCHAR(10) NOT NULL UNIQUE(n) INDEX(o)"`
	OwnerID     int64  `xorm:"NOT NULL UNIQUE(n) INDEX(o)"`
	Name        string `xorm:"VARCHAR(50) NOT NULL"`
	LowerName   string `xorm:"VARCHAR(50) NOT NULL UNIQUE(n)"`
	BaseRole    string `xorm:"VARCHAR(20) NOT NULL"`
	Permissions string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedBy   int64
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix timeutil.TimeStamp `xorm:"updated"`
}

func (Role) TableName() string { return "slithub_role" }

func init() {
	db.RegisterModel(new(Role))
	db.RegisterModel(new(Assignment))
	erasure.RegisterCleaner("slithub_role_assignment", func(ctx context.Context, uid int64) (int64, error) {
		return db.GetEngine(ctx).Where(builder.Eq{"principal_type": PrincipalUser, "principal_id": uid}).Delete(new(Assignment))
	})
	erasure.RegisterActorColumn("slithub_role", "created_by")
	erasure.RegisterActorColumn("slithub_role_assignment", "created_by")
}

// PermissionList is the sorted list of the role's extra permissions.
func (r *Role) PermissionList() []string {
	if r.Permissions == "" {
		return nil
	}
	return strings.Split(r.Permissions, ",")
}

// SetPermissions stores ps sorted and without duplicates.
func (r *Role) SetPermissions(ps []string) {
	ps = slices.Clone(ps)
	slices.Sort(ps)
	r.Permissions = strings.Join(slices.Compact(ps), ",")
}

// NameTaken reports whether another role of the scope has the name (case-insensitive).
func NameTaken(ctx context.Context, scope string, ownerID int64, name string, exceptID int64) (bool, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"scope": scope, "owner_id": ownerID, "lower_name": strings.ToLower(name)}.
		And(builder.Neq{"id": exceptID})).Exist(new(Role))
}

// CreateRole inserts r.
func CreateRole(ctx context.Context, r *Role) error {
	r.LowerName = strings.ToLower(r.Name)
	return db.Insert(ctx, r)
}

// UpdateRole writes name, base role and permissions of r.
func UpdateRole(ctx context.Context, r *Role) error {
	r.LowerName = strings.ToLower(r.Name)
	_, err := db.GetEngine(ctx).ID(r.ID).Cols("name", "lower_name", "base_role", "permissions", "updated_unix").Update(r)
	return err
}

// DeleteRole deletes the role and its assignments; it returns the number of removed assignments.
func DeleteRole(ctx context.Context, id int64) (int64, error) {
	n, err := db.GetEngine(ctx).Where(builder.Eq{"role_id": id}).Delete(new(Assignment))
	if err != nil {
		return 0, err
	}
	_, err = db.GetEngine(ctx).ID(id).Delete(new(Role))
	return n, err
}

// GetRole returns the role with id, ErrRoleNotExist when absent.
func GetRole(ctx context.Context, id int64) (*Role, error) {
	r := new(Role)
	has, err := db.GetEngine(ctx).ID(id).Get(r)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrRoleNotExist
	}
	return r, nil
}

// ListRoles lists the roles of one scope ordered by name.
func ListRoles(ctx context.Context, scope string, ownerID int64) ([]*Role, error) {
	rows := make([]*Role, 0)
	return rows, db.GetEngine(ctx).Where(builder.Eq{"scope": scope, "owner_id": ownerID}).OrderBy("lower_name").Find(&rows)
}

// CountRoles counts the roles of one scope.
func CountRoles(ctx context.Context, scope string, ownerID int64) (int64, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"scope": scope, "owner_id": ownerID}).Count(new(Role))
}

// DeleteScopeRoles deletes the roles of an organisation or repository scope and their assignments; it returns
// the number of deleted roles. The instance scope is never deleted here.
func DeleteScopeRoles(ctx context.Context, scope string, ownerID int64) (int64, error) {
	if scope != ScopeOrg && scope != ScopeRepo {
		return 0, nil
	}
	ids := builder.Select("id").From("slithub_role").Where(builder.Eq{"scope": scope, "owner_id": ownerID})
	if _, err := db.GetEngine(ctx).Where(builder.In("role_id", ids)).Delete(new(Assignment)); err != nil {
		return 0, err
	}
	return db.GetEngine(ctx).Where(builder.Eq{"scope": scope, "owner_id": ownerID}).Delete(new(Role))
}
