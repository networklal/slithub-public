// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

// Principal names who receives a role: a user by name, a team by ID, an invited group by ID, or a directory group
// by source name and group name (new mapping) or by its ID (removal).
type Principal struct {
	Type       string // slithub_role_model.PrincipalUser, PrincipalTeam, PrincipalGroup or PrincipalDirGroup
	Name       string
	TeamID     int64
	GroupID    int64
	SourceName string
	Group      string
	DirGroupID int64
}

var errUserActive = refuse(util.ErrUnprocessableContent, "user", "active", "the account is not active")

// mayAssign is the 013 Rule 6 check: owner, site administrator, or assign_roles at the target; a delegated
// assigner may not give a role above his own base rank or with a permission he lacks. It runs before any lookup
// of the assignee (013 #5).
func mayAssign(ctx context.Context, doer *user_model.User, s Scope) (full bool, g slithub_role_model.Grant, err error) {
	return may(ctx, doer, s, slithub_role_model.PermAssignRoles, errAssignRoles)
}

// shortcut: the cap reads the role grant only, not upstream collaboration or team modes; a delegated assigner with
// a low role and a high team grant is capped at the role, the conservative side.
func checkCap(full bool, g slithub_role_model.Grant, row slithub_role_model.Row) error {
	if full || withinGrant(row, g) {
		return nil
	}
	return errAssignCap
}

// withinGrant reports whether row gives nothing beyond the delegated holder's grant on any axis of the matrix:
// rank, access mode, every unit mode and every extra permission (D-146, X15-22).
func withinGrant(row slithub_role_model.Row, g slithub_role_model.Grant) bool {
	if row.Rank > g.Rank || row.Mode > g.Mode {
		return false
	}
	for _, t := range slithub_role_model.MatrixUnits {
		if row.UnitMode(t) > g.UnitMode(t) {
			return false
		}
	}
	for _, p := range row.Perms {
		if !g.Has(p) {
			return false
		}
	}
	return true
}

var errTeamAccess = refuse(util.ErrPermissionDenied, "team", "team_access", "only organisation owners may change team access to this repository")

// mayChangeTeamAccess honours the organisation switch RepoAdminChangeTeamAccess on team role rows (D-147, the
// rule of access_model CanDoerManageOrgRepoCollaboratorTeam): with the switch off only an organisation owner or an
// unbarred site administrator changes the rows of a team. A personal repository is not limited.
func mayChangeTeamAccess(ctx context.Context, doer *user_model.User, s Scope) error {
	var orgID int64
	switch s.Kind {
	case slithub_role_model.ScopeRepo:
		if err := s.Repo.LoadOwner(ctx); err != nil {
			return err
		}
		if !s.Repo.Owner.IsOrganization() {
			return nil
		}
		orgID = s.Repo.OwnerID
	case slithub_role_model.ScopeOrg:
		orgID = s.ID
	default:
		return nil
	}
	org, err := user_model.GetUserByID(ctx, orgID)
	if err != nil {
		return err
	}
	if org.RepoAdminChangeTeamAccess {
		return nil
	}
	if doer.IsAdmin && barredFor(ctx, doer, s) { // BR-IAM-04-017: a barred instance owner is judged as a non-administrator
		c := *doer
		c.IsAdmin = false
		doer = &c
	}
	owner, err := grouprole.IsOwnerActing(ctx, doer, orgID) // slithub: BR-GOV-02-008
	if err != nil {
		return err
	}
	if !owner {
		return errTeamAccess
	}
	return nil
}

// checkCapPrev applies checkCap to the role the write replaces or removes (a key, role:<id>, or ""): a delegated
// assigner may not overwrite a role above his own, e.g. Guest over an Owner row (013 Rule 6).
func checkCapPrev(ctx context.Context, full bool, g slithub_role_model.Grant, prev string) error {
	if full || prev == "" {
		return nil
	}
	ref, ok := ParseRef(prev)
	if !ok {
		return errAssignCap
	}
	row, err := slithub_role_model.RowOf(ctx, ref.Key, ref.ID)
	if err != nil {
		return err
	}
	return checkCap(full, g, row)
}

func orgOf(ctx context.Context, s Scope) (int64, error) {
	if s.Kind == slithub_role_model.ScopeOrg {
		return s.ID, nil
	}
	if err := s.Repo.LoadOwner(ctx); err != nil {
		return 0, err
	}
	if !s.Repo.Owner.IsOrganization() {
		return 0, nil
	}
	return s.Repo.OwnerID, nil
}

func loadAssignee(ctx context.Context, name string) (*user_model.User, error) {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return nil, errUserNotFound
		}
		return nil, err
	}
	return u, checkAssignee(ctx, u)
}

func checkAssignee(ctx context.Context, u *user_model.User) error {
	if u.IsOrganization() {
		return errUserNotFound
	}
	if !u.IsActive {
		return errUserActive
	}
	if err := slithub_placeholder_model.MayJoin(u); err != nil {
		return err
	}
	if isAuditor(ctx, u) {
		return errAuditorAssignee
	}
	return nil
}

func loadTeam(ctx context.Context, s Scope, teamID int64) (*organization.Team, error) {
	orgID, err := orgOf(ctx, s)
	if err != nil {
		return nil, err
	}
	t, err := organization.GetTeamByID(ctx, teamID)
	if err != nil {
		if organization.IsErrTeamNotExist(err) {
			return nil, errTeamNotFound
		}
		return nil, err
	}
	if orgID == 0 || t.OrgID != orgID {
		return nil, errTeamNotFound
	}
	return t, nil
}

func assignFields(role string, s Scope, principalType string, principalID int64) map[string]any {
	if role == "" {
		return nil
	}
	return map[string]any{"role": role, "target_type": s.Kind, "target_id": s.ID, "principal_type": principalType, "principal_id": principalID}
}

func roleString(a *slithub_role_model.Assignment) string {
	if a == nil {
		return ""
	}
	if a.RoleID > 0 {
		return "role:" + strconv.FormatInt(a.RoleID, 10)
	}
	return a.RoleKey
}

// plainKeys are the roles an upstream collaboration row expresses fully (contract S29 section 2, storage).
var plainKeys = map[string]bool{slithub_role_model.KeyReporter: true, slithub_role_model.KeyDeveloper: true, slithub_role_model.KeyOwner: true}

// currentRepoUserRole is the role of user on repo: the role row, else the role of the collaboration mode.
func currentRepoUserRole(ctx context.Context, repo *repo_model.Repository, uid int64) (string, *repo_model.Collaboration, error) {
	a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, uid)
	if err != nil {
		return "", nil, err
	}
	c, has, err := db.Get[repo_model.Collaboration](ctx, builder.Eq{"repo_id": repo.ID, "user_id": uid})
	if err != nil {
		return "", nil, err
	}
	if !has {
		c = nil
	}
	if a != nil {
		return roleString(a), c, nil
	}
	if c != nil {
		return slithub_role_model.ModeKeys[c.Mode], c, nil
	}
	return "", nil, nil
}

// storeRepoUser writes a user role on a repository: the upstream collaboration row carries the role's code mode
// when it is read or above, the role row everything else (contract S29 section 2, storage). It returns the
// previous role.
func storeRepoUser(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, ref RoleRef, row slithub_role_model.Row) (string, error) {
	prev, collab, err := currentRepoUserRole(ctx, repo, u.ID)
	if err != nil {
		return "", err
	}
	if ref.ID == 0 && plainKeys[ref.Key] {
		_, err = slithub_role_model.DeleteAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, u.ID)
	} else {
		_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
			TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: u.ID,
			RoleKey: ref.Key, RoleID: ref.ID, CreatedBy: doer.ID,
		})
	}
	if err != nil {
		return "", err
	}
	if code := row.UnitMode(unit.TypeCode); code >= perm.AccessModeRead {
		err = repo_service.AddOrUpdateCollaborator(ctx, repo, u, code)
	} else if collab != nil {
		err = repo_service.DeleteCollaboration(ctx, repo, u)
	}
	return prev, err
}

// Assign gives the principal the role at the target (001, 013 Rule 6). It replaces the principal's previous role
// there and records role_assign.
func Assign(ctx context.Context, doer *user_model.User, s Scope, p Principal, ref RoleRef) error {
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return err
	}
	row, err := rowAt(ctx, s, ref)
	if err != nil {
		return err
	}
	if err := checkCap(full, g, row); err != nil {
		return err
	}
	switch p.Type {
	case slithub_role_model.PrincipalUser:
		u, err := loadAssignee(ctx, p.Name)
		if err != nil {
			return err
		}
		if s.Kind == slithub_role_model.ScopeOrg { // X13-51: an organisation-scope user assignee is a member
			member, err := organization.IsOrganizationMember(ctx, s.ID, u.ID)
			if err != nil {
				return err
			}
			if !member {
				return refuse(util.ErrUnprocessableContent, "user", "org_member", "%s is not a member of the organisation", u.Name)
			}
		}
		return assignUser(ctx, doer, s, u, ref, row, full, g)
	case slithub_role_model.PrincipalGroup:
		return assignGroup(ctx, doer, s, p.GroupID, ref, row, full, g)
	case slithub_role_model.PrincipalDirGroup:
		_, err := assignDirGroup(ctx, doer, s, p, ref, full, g)
		return err
	}
	t, err := loadTeam(ctx, s, p.TeamID)
	if err != nil {
		return err
	}
	if s.Kind == slithub_role_model.ScopeRepo {
		if err := mayChangeTeamAccess(ctx, doer, s); err != nil {
			return err
		}
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := slithub_role_model.GetAssignment(ctx, s.Kind, s.ID, slithub_role_model.PrincipalTeam, t.ID)
		if err != nil {
			return err
		}
		if err := checkCapPrev(ctx, full, g, roleString(cur)); err != nil {
			return err
		}
		prev, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
			TargetType: s.Kind, TargetID: s.ID, PrincipalType: slithub_role_model.PrincipalTeam, PrincipalID: t.ID,
			RoleKey: ref.Key, RoleID: ref.ID, CreatedBy: doer.ID,
		})
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleAssign, auditScope(ctx, s),
			assignFields(roleString(prev), s, slithub_role_model.PrincipalTeam, t.ID), assignFields(ref.String(), s, slithub_role_model.PrincipalTeam, t.ID))
	})
}

func assignUser(ctx context.Context, doer *user_model.User, s Scope, u *user_model.User, ref RoleRef, row slithub_role_model.Row, full bool, g slithub_role_model.Grant) error {
	if !full && u.ID == doer.ID {
		return errSelfAssign
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		var prev string
		if !full {
			var cur string
			if s.Kind == slithub_role_model.ScopeRepo {
				var err error
				if cur, _, err = currentRepoUserRole(ctx, s.Repo, u.ID); err != nil {
					return err
				}
			} else {
				a, err := slithub_role_model.GetAssignment(ctx, s.Kind, s.ID, slithub_role_model.PrincipalUser, u.ID)
				if err != nil {
					return err
				}
				cur = roleString(a)
			}
			if err := checkCapPrev(ctx, full, g, cur); err != nil {
				return err
			}
		}
		if s.Kind == slithub_role_model.ScopeRepo {
			var err error
			if prev, err = storeRepoUser(ctx, doer, s.Repo, u, ref, row); err != nil {
				return err
			}
		} else {
			a, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{
				TargetType: s.Kind, TargetID: s.ID, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: u.ID,
				RoleKey: ref.Key, RoleID: ref.ID, CreatedBy: doer.ID,
			})
			if err != nil {
				return err
			}
			prev = roleString(a)
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleAssign, auditScope(ctx, s),
			assignFields(prev, s, slithub_role_model.PrincipalUser, u.ID), assignFields(ref.String(), s, slithub_role_model.PrincipalUser, u.ID))
	})
}

// Unassign removes the principal's role at the target when it is the referenced role; 404 otherwise.
func Unassign(ctx context.Context, doer *user_model.User, s Scope, p Principal, ref RoleRef) error {
	full, g, err := mayAssign(ctx, doer, s)
	if err != nil {
		return err
	}
	row, err := rowAt(ctx, s, ref)
	if err != nil {
		return err
	}
	if err := checkCap(full, g, row); err != nil {
		return err
	}
	var principalID int64
	switch p.Type {
	case slithub_role_model.PrincipalGroup:
		principalID = p.GroupID
	case slithub_role_model.PrincipalDirGroup:
		principalID = p.DirGroupID
	case slithub_role_model.PrincipalUser:
		u, err := user_model.GetUserByName(ctx, p.Name)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				return errUserNotFound
			}
			return err
		}
		if s.Kind == slithub_role_model.ScopeRepo {
			return unassignRepoUser(ctx, doer, s, u, ref.String())
		}
		principalID = u.ID
	default:
		t, err := loadTeam(ctx, s, p.TeamID)
		if err != nil {
			return err
		}
		if s.Kind == slithub_role_model.ScopeRepo {
			if err := mayChangeTeamAccess(ctx, doer, s); err != nil {
				return err
			}
		}
		principalID = t.ID
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		a, err := slithub_role_model.GetAssignment(ctx, s.Kind, s.ID, p.Type, principalID)
		if err != nil {
			return err
		}
		if a == nil || roleString(a) != ref.String() {
			return errAssignmentMissing
		}
		if _, err := slithub_role_model.DeleteAssignment(ctx, s.Kind, s.ID, p.Type, principalID); err != nil {
			return err
		}
		if p.Type == slithub_role_model.PrincipalDirGroup {
			if err := slithub_role_model.DeleteDirGroupIfUnused(ctx, principalID); err != nil {
				return err
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, auditScope(ctx, s), assignFields(ref.String(), s, p.Type, principalID),
			assignFields("none", s, p.Type, principalID))
	})
}

func unassignRepoUser(ctx context.Context, doer *user_model.User, s Scope, u *user_model.User, role string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, collab, err := currentRepoUserRole(ctx, s.Repo, u.ID)
		if err != nil {
			return err
		}
		if cur == "" || cur != role {
			return errAssignmentMissing
		}
		if _, err := slithub_role_model.DeleteAssignment(ctx, slithub_role_model.ScopeRepo, s.ID, slithub_role_model.PrincipalUser, u.ID); err != nil {
			return err
		}
		if collab != nil {
			if err := repo_service.DeleteCollaboration(ctx, s.Repo, u); err != nil {
				return err
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleUnassign, auditScope(ctx, s), assignFields(role, s, slithub_role_model.PrincipalUser, u.ID),
			assignFields("none", s, slithub_role_model.PrincipalUser, u.ID))
	})
}

// TeamAssignment is one role of a team, for the team page.
type TeamAssignment struct {
	TargetType string
	TargetID   int64
	TargetName string
	Role       string
}

// TeamAssignments lists the roles of a team with the target names.
func TeamAssignments(ctx context.Context, team *organization.Team) ([]*TeamAssignment, error) {
	rows, err := slithub_role_model.ListPrincipalAssignments(ctx, slithub_role_model.PrincipalTeam, team.ID)
	if err != nil {
		return nil, err
	}
	out := make([]*TeamAssignment, 0, len(rows))
	for _, a := range rows {
		ta := &TeamAssignment{TargetType: a.TargetType, TargetID: a.TargetID, Role: RoleLabel(ctx, a)}
		if a.TargetType == slithub_role_model.ScopeRepo {
			if r, err := repo_model.GetRepositoryByID(ctx, a.TargetID); err == nil {
				ta.TargetName = r.Name
			}
		}
		out = append(out, ta)
	}
	return out, nil
}

// RoleLabel is the display name of an assignment's role.
func RoleLabel(ctx context.Context, a *slithub_role_model.Assignment) string {
	row, err := slithub_role_model.RowOf(ctx, a.RoleKey, a.RoleID)
	if err != nil {
		return roleString(a)
	}
	return row.Label
}

// Assignments lists the user and team roles held at the target (for the organisation page).
func Assignments(ctx context.Context, s Scope) ([]*slithub_role_model.Assignment, error) {
	return slithub_role_model.ListAssignments(ctx, s.Kind, s.ID)
}
