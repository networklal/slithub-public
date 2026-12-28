// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"fmt"
	"slices"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"                                   // slithub: BR-GOV-02-008
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	"gitea.dev/models/slithub/role/rolecond"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
)

// Grant is the per-unit maximum and the permission union of every role that reaches a repository or organisation.
type Grant struct {
	Mode  perm.AccessMode
	Units map[unit.Type]perm.AccessMode
	Perms []string
	Rank  int // highest base rank, the assign cap of a delegated assigner
	Found bool
}

// UnitMode is the grant's mode on unit t.
func (g Grant) UnitMode(t unit.Type) perm.AccessMode {
	if m, ok := g.Units[t]; ok {
		return m
	}
	return g.Mode
}

// Has reports whether the grant holds the extra permission p.
func (g Grant) Has(p string) bool { return slices.Contains(g.Perms, p) }

func (g *Grant) add(r Row) {
	if g.Units == nil {
		g.Units = make(map[unit.Type]perm.AccessMode, len(MatrixUnits))
	}
	if !g.Found || r.Rank > g.Rank {
		g.Rank = r.Rank
	}
	g.Found = true
	g.Mode = max(g.Mode, r.Mode)
	for _, t := range MatrixUnits {
		g.Units[t] = max(g.Units[t], r.UnitMode(t))
	}
	g.Perms = union(g.Perms, r.Perms)
}

func principalCond(_ context.Context, uid int64) builder.Cond {
	return rolecond.PrincipalCond(uid)
}

func targetCond(targetType string, ids ...int64) builder.Cond {
	return builder.Eq{"slithub_role_assignment.target_type": targetType}.And(builder.In("slithub_role_assignment.target_id", ids))
}

func findAssignments(ctx context.Context, uid int64, target builder.Cond) ([]*Assignment, error) {
	rows := make([]*Assignment, 0)
	err := db.GetEngine(ctx).Table("slithub_role_assignment").Where(principalCond(ctx, uid).And(target)).Find(&rows)
	return rows, err
}

func orgAndAncestors(orgID int64) []int64 {
	return append([]int64{orgID}, grouptree.Ancestors(orgID)...)
}

// instanceSecurityCond selects the instance-scope rows that reach every repository: security_manager and custom
// instance roles based on it (contract S37 section 2, Reading 009 scopes). No other instance row (the instance-owner
// mark among them) is resolved for a repository.
func instanceSecurityCond() builder.Cond {
	return targetCond(ScopeInstance, 0).And(builder.Or(
		builder.Eq{"slithub_role_assignment.role_key": KeySecurityManager, "slithub_role_assignment.role_id": 0},
		builder.In("slithub_role_assignment.role_id", builder.Select("id").From("slithub_role").
			Where(builder.Eq{"scope": ScopeInstance, "base_role": KeySecurityManager})),
	))
}

// collectRoleKeys returns the predefined keys and custom role IDs that reach repo for user: assignments on the
// repository, on its owner organisation and its ancestor groups (user rows and team rows), the instance security
// manager rows, and the keys of every
// registered ExtraRolesFunc.
func collectRoleKeys(ctx context.Context, repo *repo_model.Repository, user *user_model.User) (keys []string, roleIDs []int64, err error) {
	rows, err := findAssignments(ctx, user.ID, builder.Or(targetCond(ScopeRepo, repo.ID), targetCond(ScopeOrg, orgAndAncestors(repo.OwnerID)...), instanceSecurityCond()))
	if err != nil {
		return nil, nil, err
	}
	for _, a := range rows {
		if a.RoleID > 0 {
			roleIDs = append(roleIDs, a.RoleID)
		} else if a.RoleKey != "" {
			keys = append(keys, a.RoleKey)
		}
	}
	for _, f := range extraRoles {
		ks, ids, err := f(ctx, repo, user)
		if err != nil {
			return nil, nil, err
		}
		for _, k := range ks {
			key, ok := ParseRoleKey(k)
			if !ok {
				return nil, nil, fmt.Errorf("role: extra role key %q is not a predefined role", k)
			}
			keys = append(keys, key)
		}
		roleIDs = append(roleIDs, ids...)
	}
	return keys, roleIDs, nil
}

func grantOf(ctx context.Context, keys []string, roleIDs []int64) (Grant, error) {
	var g Grant
	for _, k := range keys {
		if r, ok := Predefined(k); ok {
			g.add(r)
		}
	}
	if len(roleIDs) == 0 {
		return g, nil
	}
	roles := make([]*Role, 0, len(roleIDs))
	if err := db.GetEngine(ctx).In("id", roleIDs).Find(&roles); err != nil {
		return g, err
	}
	for _, r := range roles {
		g.add(r.Row())
	}
	return g, nil
}

// ResolveRepoRole is the grant of every role that reaches repo for user.
func ResolveRepoRole(ctx context.Context, repo *repo_model.Repository, user *user_model.User) (Grant, error) {
	keys, ids, err := collectRoleKeys(ctx, repo, user)
	if err != nil {
		return Grant{}, err
	}
	return grantOf(ctx, keys, ids)
}

// ResolveOrgRole is the grant of the user's roles (user and team rows) on an organisation and its ancestors.
func ResolveOrgRole(ctx context.Context, orgID, uid int64) (Grant, error) {
	rows, err := findAssignments(ctx, uid, targetCond(ScopeOrg, orgAndAncestors(orgID)...))
	if err != nil {
		return Grant{}, err
	}
	var keys []string
	var ids []int64
	for _, a := range rows {
		if a.RoleID > 0 {
			ids = append(ids, a.RoleID)
		} else {
			keys = append(keys, a.RoleKey)
		}
	}
	return grantOf(ctx, keys, ids)
}

// IsAuditor reports whether u is of the auditor class; a read error counts as auditor (fail closed).
func IsAuditor(ctx context.Context, u *user_model.User) bool {
	if u == nil || u.ID <= 0 {
		return false
	}
	c, err := slithub_userclass_model.GetClass(ctx, u.ID)
	return err != nil || c == slithub_userclass_model.ClassAuditor
}

// RepoRoleHolders lists the users whom a role assignment that grants a read unit reaches on repo: the inverse of
// collectRoleKeys and rolecond.PrincipalCond (BR-IAM-04-008); a change to one must change the others.
func RepoRoleHolders(ctx context.Context, repo *repo_model.Repository) ([]int64, error) {
	rows := make([]*Assignment, 0)
	targets := builder.Or(targetCond(ScopeRepo, repo.ID), targetCond(ScopeOrg, orgAndAncestors(repo.OwnerID)...), instanceSecurityCond())
	if err := db.GetEngine(ctx).Table("slithub_role_assignment").Where(targets.And(rolecond.ReadRoleCond(rolecond.ReadKeys))).Find(&rows); err != nil {
		return nil, err
	}
	// one IN per principal type and member organisation: a term per row overflows SQLite's expression depth
	type group struct {
		principal string
		membersOf int64 // X15-04, D-148: members only
	}
	principals := map[group][]int64{}
	for _, a := range rows {
		g := group{principal: a.PrincipalType}
		if a.TargetType == ScopeOrg && a.PrincipalType != PrincipalTeam {
			g.membersOf = a.TargetID
		}
		principals[g] = append(principals[g], a.PrincipalID)
	}
	var conds []builder.Cond
	for g, pids := range principals {
		var cond builder.Cond
		switch g.principal {
		case PrincipalUser:
			cond = builder.In("id", pids)
		case PrincipalTeam:
			cond = builder.In("id", builder.Select("uid").From("team_user").Where(builder.In("team_id", pids)))
		case PrincipalDirGroup:
			active := builder.Select("id").From("slithub_role_dirgroup").Where(builder.In("source_id",
				builder.Select("id").From("login_source").Where(builder.Eq{"is_active": true})))
			cond = builder.In("id", builder.Select("user_id").From("slithub_role_dirmember").
				Where(builder.In("dirgroup_id", pids).And(builder.In("dirgroup_id", active))))
		default: // a group principal applies through a share only
			continue
		}
		if g.membersOf != 0 {
			cond = cond.And(builder.In("id", builder.Select("uid").From("org_user").Where(builder.Eq{"org_id": g.membersOf})))
		}
		conds = append(conds, cond)
	}
	ids := make([]int64, 0)
	if len(conds) == 0 {
		return ids, nil
	}
	return ids, db.GetEngine(ctx).Table("`user`").Where(builder.Or(conds...)).Cols("id").Find(&ids)
}

// skip reports whether roles do not apply to user on repo: no user, an auditor, or a user blocked by the
// organisation two-factor rule.
func skip(ctx context.Context, repo *repo_model.Repository, user *user_model.User) (bool, error) {
	if user == nil || user.ID <= 0 || IsAuditor(ctx, user) {
		return true, nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return true, err
	}
	_, blocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, repo.Owner, user, repo.IsPrivate)
	return err != nil || blocked, err
}

// floorOf is the public floor of unit u that upstream applies after the resolver (applyPublicAccessPermission): the
// larger of its anonymous and everyone modes, each counted from read up, none under FORCE_PRIVATE.
func floorOf(u *repo_model.RepoUnit) perm.AccessMode {
	if setting.Repository.ForcePrivate {
		return perm.AccessModeNone
	}
	f := perm.AccessModeNone
	for _, m := range []perm.AccessMode{u.AnonymousAccessMode, u.EveryoneAccessMode} {
		if m >= perm.AccessModeRead {
			f = max(f, m)
		}
	}
	return f
}

// ApplyRepoRole raises mode and the unit modes to the role grant of user on repo (contract S29 section 4, 001 #2).
// Each unit ends at max(upstream mode, the role's unit mode), where the upstream mode of a unit the map lacks is the
// public floor (anonymous and everyone access modes) as upstream computes it, so the role adds at most its matrix row
// and never hides a floor (X12-32). It returns its inputs unchanged for no user, a mode of admin or above, an auditor, a user blocked by the
// organisation two-factor rule, or when no role reaches the repository; on error it returns its inputs and the error.
func ApplyRepoRole(ctx context.Context, repo *repo_model.Repository, user *user_model.User, mode perm.AccessMode, unitsMode map[unit.Type]perm.AccessMode) (perm.AccessMode, map[unit.Type]perm.AccessMode, error) {
	if user == nil || user.ID <= 0 || mode >= perm.AccessModeAdmin {
		return mode, unitsMode, nil
	}
	if s, err := skip(ctx, repo, user); s || err != nil {
		return mode, unitsMode, err
	}
	g, err := ResolveRepoRole(ctx, repo, user)
	if err != nil || !g.Found {
		return mode, unitsMode, err
	}
	// an internal repository has no public floor for an anonymous or restricted reader // slithub: BR-REPO-01-029
	hidden, err := slithub_repovisibility_model.HiddenFrom(ctx, repo.ID, repo.IsPrivate, user) // slithub: BR-REPO-01-029
	if err != nil {                                                                            // slithub: BR-REPO-01-029
		return mode, unitsMode, err // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	out := make(map[unit.Type]perm.AccessMode, len(repo.Units))
	for _, u := range repo.Units {
		up, ok := unitsMode[u.Type]
		if !ok {
			f := floorOf(u) // slithub: BR-REPO-01-029
			if hidden {     // slithub: BR-REPO-01-029
				f = perm.AccessModeNone // slithub: BR-REPO-01-029
			} // slithub: BR-REPO-01-029
			if unitsMode == nil || f >= perm.AccessModeRead { // slithub: BR-REPO-01-029
				up = max(mode, f)
			} else {
				up = perm.AccessModeNone
			}
		}
		m := max(up, g.UnitMode(u.Type))
		if unitsMode != nil && m == perm.AccessModeNone {
			continue // upstream drops the unit
		}
		out[u.Type] = m
	}
	return max(mode, g.Mode), out, nil
}

// HasRepoPermission reports whether a role that reaches repo gives user the extra permission p.
func HasRepoPermission(ctx context.Context, repo *repo_model.Repository, user *user_model.User, p string) (bool, error) {
	g, err := RepoGrant(ctx, repo, user)
	return g.Has(p), err
}

// RepoGrant is ResolveRepoRole with the skips of ApplyRepoRole (an empty grant when roles do not apply).
func RepoGrant(ctx context.Context, repo *repo_model.Repository, user *user_model.User) (Grant, error) {
	if s, err := skip(ctx, repo, user); s || err != nil {
		return Grant{}, err
	}
	g, err := ResolveRepoRole(ctx, repo, user) // slithub: BR-GOV-02-008
	if err != nil {                            // slithub: BR-GOV-02-008
		return Grant{}, err // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	sa, err := grouprole.Acting(ctx, repo.OwnerID, user.ID) // slithub: BR-GOV-02-008
	if err != nil || sa == nil {                            // slithub: BR-GOV-02-008
		return g, err // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	saGrant, err := RepoGrant(ctx, repo, sa) // slithub: BR-GOV-02-008
	if err != nil {                          // slithub: BR-GOV-02-008
		return Grant{}, err // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	// a right one has as administrator and the other only by a role is refused too: closed side (BR-GOV-02-008) // slithub: BR-GOV-02-008
	g.Perms = slices.DeleteFunc(slices.Clone(g.Perms), func(p string) bool { return !saGrant.Has(p) }) // slithub: BR-GOV-02-008
	g.Rank = min(g.Rank, saGrant.Rank)                                                                 // slithub: BR-GOV-02-008
	return g, nil                                                                                      // slithub: BR-GOV-02-008
}

// HasOrgPermission reports whether a role on the organisation or an ancestor gives user uid the extra permission p.
func HasOrgPermission(ctx context.Context, orgID, uid int64, p string) (bool, error) {
	g, err := OrgGrant(ctx, orgID, uid)
	return g.Has(p), err
}

// OrgGrant is ResolveOrgRole, empty for an auditor and for a user blocked by the organisation two-factor rule
// (X12-34; owners and site administrators are exempt there).
func OrgGrant(ctx context.Context, orgID, uid int64) (Grant, error) {
	if uid <= 0 || IsAuditor(ctx, &user_model.User{ID: uid}) {
		return Grant{}, nil
	}
	org, err := user_model.GetUserByID(ctx, orgID)
	if err != nil {
		return missingEmpty(orgID, uid, err)
	}
	u, err := user_model.GetUserByID(ctx, uid)
	if err != nil {
		return missingEmpty(orgID, uid, err)
	}
	if _, blocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, org, u, true); err != nil || blocked {
		return Grant{}, err
	}
	return ResolveOrgRole(ctx, orgID, uid)
}

// missingEmpty fails closed for a missing user or organisation (X13-27): an empty grant and no error; other
// errors stay errors.
func missingEmpty(orgID, uid int64, err error) (Grant, error) {
	if user_model.IsErrUserNotExist(err) {
		log.Warn("slithub OrgGrant: missing user or organisation %d/%d", orgID, uid)
		return Grant{}, nil
	}
	return Grant{}, err
}

// PackageMode is the package access of the organisation role grant of uid on orgID (X13-15, BR-IAM-04-001): the
// hook in services/context/package.go raises the package access to it, never lowers it.
func PackageMode(ctx context.Context, orgID, uid int64) (perm.AccessMode, error) {
	g, err := OrgGrant(ctx, orgID, uid)
	if err != nil {
		return perm.AccessModeNone, err
	}
	return g.UnitMode(unit.TypePackages), nil
}

// OrgAssignments are the organisation-scope rows on orgID and its ancestors that reach uid through any principal
// (X13-13).
func OrgAssignments(ctx context.Context, orgID, uid int64) ([]*Assignment, error) {
	return findAssignments(ctx, uid, targetCond(ScopeOrg, orgAndAncestors(orgID)...))
}
