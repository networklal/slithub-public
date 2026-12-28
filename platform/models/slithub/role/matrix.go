// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
)

// Predefined role keys in rank order (contract S29 section 2, BR-IAM-04-001 Rule 1).
const (
	KeyMinimal         = "minimal"
	KeyGuest           = "guest"
	KeyPlanner         = "planner"
	KeyReporter        = "reporter"
	KeyTriage          = "triage"
	KeySecurityManager = "security_manager"
	KeyDeveloper       = "developer"
	KeyMaintain        = "maintain"
	KeyOwner           = "owner"
)

// Extra permissions of custom roles (BR-IAM-04-013 Rule 4, the closed set of contract S29 section 2).
const (
	PermManageRoles        = "manage_roles"
	PermAssignRoles        = "assign_roles"
	PermManageDeployTokens = "manage_deploy_tokens"
)

// PermManageSecurity is the row permission of security_manager (contract S37 section 3): the alerts and security
// settings of every repository the row reaches. It is not an extra of the closed set, so no custom role adds it
// except through its base role.
const PermManageSecurity = "manage_security"

// Permissions is the closed set of extra permissions in display order.
var Permissions = []string{PermManageRoles, PermAssignRoles, PermManageDeployTokens}

// MatrixUnits are the units the matrix names; every other unit takes the row's access mode.
var MatrixUnits = []unit.Type{unit.TypeCode, unit.TypeIssues, unit.TypePullRequests, unit.TypeReleases, unit.TypeWiki, unit.TypeProjects, unit.TypePackages, unit.TypeActions}

// Row is one row of the documented permission matrix, or a custom role (base row plus extras).
type Row struct {
	Key   string
	Label string
	Rank  int
	Mode  perm.AccessMode
	Units map[unit.Type]perm.AccessMode
	Perms []string
}

// UnitMode is the row's mode on unit t.
func (r Row) UnitMode(t unit.Type) perm.AccessMode {
	if m, ok := r.Units[t]; ok {
		return m
	}
	return r.Mode
}

// Within reports whether r grants nothing beyond m: rank, the mode of every matrix unit, the base mode and
// every extra permission (contract X13b section 2 Reading X13-14, A-138).
func (r Row) Within(m Row) bool {
	if r.Rank > m.Rank || r.Mode > m.Mode {
		return false
	}
	for _, t := range MatrixUnits {
		if r.UnitMode(t) > m.UnitMode(t) {
			return false
		}
	}
	for _, p := range r.Perms {
		if !slices.Contains(m.Perms, p) {
			return false
		}
	}
	return true
}

// ModeKeys maps an upstream collaboration mode to its predefined role key (X13-24b).
var ModeKeys = map[perm.AccessMode]string{perm.AccessModeRead: KeyReporter, perm.AccessModeWrite: KeyDeveloper, perm.AccessModeAdmin: KeyOwner}

// KeyMode is the inverse of ModeKeys.
func KeyMode(key string) (perm.AccessMode, bool) {
	for m, k := range ModeKeys {
		if k == key {
			return m, true
		}
	}
	return perm.AccessModeNone, false
}

const (
	mN = perm.AccessModeNone
	mR = perm.AccessModeRead
	mW = perm.AccessModeWrite
	mA = perm.AccessModeAdmin
)

func units(code, issues, pulls, releases, wiki, projects, packages, actions perm.AccessMode) map[unit.Type]perm.AccessMode {
	return map[unit.Type]perm.AccessMode{
		unit.TypeCode: code, unit.TypeIssues: issues, unit.TypePullRequests: pulls, unit.TypeReleases: releases,
		unit.TypeWiki: wiki, unit.TypeProjects: projects, unit.TypePackages: packages, unit.TypeActions: actions,
	}
}

// matrix is the binding matrix of contract S29 section 2, in rank order.
var matrix = []Row{
	{KeyMinimal, "Minimal Access", 0, mN, units(mN, mN, mN, mN, mN, mN, mN, mN), nil},
	{KeyGuest, "Guest", 1, mN, units(mN, mR, mN, mR, mR, mR, mN, mN), nil},
	{KeyPlanner, "Planner", 2, mN, units(mN, mW, mN, mR, mW, mW, mN, mN), nil},
	{KeyReporter, "Reporter (Read)", 3, mR, units(mR, mR, mR, mR, mR, mR, mR, mR), nil},
	{KeyTriage, "Triage", 4, mR, units(mR, mW, mW, mR, mR, mR, mR, mR), nil},
	{KeySecurityManager, "Security Manager", 5, mR, units(mR, mR, mR, mR, mR, mR, mR, mR), []string{PermManageSecurity}},
	{KeyDeveloper, "Developer (Write)", 6, mW, units(mW, mW, mW, mW, mW, mW, mW, mW), nil},
	{KeyMaintain, "Maintain", 7, mW, units(mW, mW, mW, mW, mW, mW, mW, mW), []string{PermManageDeployTokens}},
	{KeyOwner, "Owner (Admin)", 8, mA, units(mA, mA, mA, mA, mA, mA, mA, mA), []string{PermAssignRoles, PermManageDeployTokens, PermManageRoles}},
}

// Specialised roles are not supersets of the rows below them (Rule 2).
var Specialised = []string{KeyPlanner, KeySecurityManager}

// Matrix returns the predefined rows in rank order.
func Matrix() []Row { return slices.Clone(matrix) }

// Predefined returns the row of a canonical key.
func Predefined(key string) (Row, bool) {
	for _, r := range matrix {
		if r.Key == key {
			return r, true
		}
	}
	return Row{}, false
}

// ParseRoleKey returns the canonical predefined key of s; read, write and admin are aliases of reporter,
// developer and owner, security-manager of security_manager (contract S37). Anything else, auditor included, is false.
func ParseRoleKey(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "read":
		s = KeyReporter
	case "write":
		s = KeyDeveloper
	case "admin":
		s = KeyOwner
	case "security-manager":
		s = KeySecurityManager
	}
	_, ok := Predefined(s)
	return s, ok
}

// ValidPermission reports whether p is one of the extra permissions.
func ValidPermission(p string) bool { return slices.Contains(Permissions, p) }

// RowOf is the row of a predefined key or, when roleID > 0, of a custom role: its base row plus its extras.
func RowOf(ctx context.Context, key string, roleID int64) (Row, error) {
	if roleID <= 0 {
		r, ok := Predefined(key)
		if !ok {
			return Row{}, ErrRoleNotExist
		}
		return r, nil
	}
	c, err := GetRole(ctx, roleID)
	if err != nil {
		return Row{}, err
	}
	return c.Row(), nil
}

// Row is the custom role's base row with its name and the union of the base and extra permissions.
func (r *Role) Row() Row {
	base, _ := Predefined(r.BaseRole)
	row := base
	row.Key, row.Label = "", r.Name
	row.Perms = union(base.Perms, r.PermissionList())
	return row
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, p := range b {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
