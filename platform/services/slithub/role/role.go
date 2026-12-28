// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package role holds the business rules of predefined and custom roles (contract S29 section 4): defining custom
// roles at instance, organisation and repository scope, assigning roles to users and teams, and the collaborator
// role storage. Every function takes the doer and checks permission itself; every change is audited in its
// transaction (R8).
package role

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_team_model "gitea.dev/models/slithub/team"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_teamrows "gitea.dev/services/slithub/teamrows"
)

// Audit actions (contract S29 section 3). role_unassign is defined in teamrows, which records it for a deleted
// team and may not import this package (services/org imports teamrows).
var (
	ActionRoleCreate   = audit_model.Define("role_create", "Created a custom role in {scope}.")
	ActionRoleUpdate   = audit_model.Define("role_update", "Changed a custom role in {scope}.")
	ActionRoleDelete   = audit_model.Define("role_delete", "Deleted a custom role in {scope}.")
	ActionRoleAssign   = audit_model.Define("role_assign", "Assigned a role in {scope}.")
	ActionRoleUnassign = slithub_teamrows.ActionRoleUnassign
)

// maxNameLength mirrors the VARCHAR(50) name column (R9: a column width, not a registry limit).
const maxNameLength = 50

// Scope is where a role is defined or assigned: the instance (ID 0), an organisation (ID is its ID) or a
// repository (ID is its ID, Repo set).
type Scope struct {
	Kind string
	ID   int64
	Repo *repo_model.Repository
}

// InstanceScope, OrgScope and RepoScope build the three scopes.
func InstanceScope() Scope       { return Scope{Kind: slithub_role_model.ScopeInstance} }
func OrgScope(orgID int64) Scope { return Scope{Kind: slithub_role_model.ScopeOrg, ID: orgID} }
func RepoScope(repo *repo_model.Repository) Scope {
	return Scope{Kind: slithub_role_model.ScopeRepo, ID: repo.ID, Repo: repo}
}

func refuse(kind error, object, rule, format string, args ...any) error {
	return util.ErrorWrap(kind, "%s: rule %s: %s", object, rule, fmt.Sprintf(format, args...))
}

var (
	errAuditorDoer       = refuse(util.ErrPermissionDenied, "user", "auditor_class", "an auditor cannot change roles")
	errManageRoles       = refuse(util.ErrPermissionDenied, "role", "manage_roles", "you may not manage roles here")
	errAssignRoles       = refuse(util.ErrPermissionDenied, "role", "assign_roles", "you may not assign roles here")
	errAssignCap         = refuse(util.ErrPermissionDenied, "role", "assign_cap", "you may not assign a role above your own")
	errInstanceReadOnly  = refuse(util.ErrPermissionDenied, "role", "instance_role_read_only", "an instance role is edited by a site administrator only")
	errPredefinedRO      = refuse(util.ErrPermissionDenied, "role", "predefined_read_only", "a predefined role cannot be changed")
	errRepoRoleScope     = refuse(util.ErrUnprocessableContent, "role", "scope", "a repository role is assigned on its repository only")
	errNameRequired      = refuse(util.ErrUnprocessableContent, "name", "required", "a name is required")
	errNameSize          = refuse(util.ErrUnprocessableContent, "name", "max_size", "at most %d characters", maxNameLength)
	errNameUnique        = refuse(util.ErrAlreadyExist, "name", "unique", "a role with this name exists in this scope")
	errAuditorBase       = refuse(util.ErrUnprocessableContent, "base_role", "auditor_not_base", "the auditor role cannot be a base role")
	errAuditorAssignee   = refuse(util.ErrUnprocessableContent, "user", "auditor_class", "an auditor cannot hold a role")
	errAssignmentMissing = util.ErrorWrap(util.ErrNotExist, "role assignment not found")
	errUserNotFound      = util.ErrorWrap(util.ErrNotExist, "user not found")
	errTeamNotFound      = util.ErrorWrap(util.ErrNotExist, "team not found")
	errSelfAssign        = refuse(util.ErrPermissionDenied, "role", "self_assign", "you may not assign a role to yourself")
)

func errBaseEnum() error {
	keys := make([]string, 0, len(slithub_role_model.Matrix()))
	for _, r := range slithub_role_model.Matrix() {
		keys = append(keys, r.Key)
	}
	return refuse(util.ErrUnprocessableContent, "base_role", "enum", "one of %s", strings.Join(keys, ", "))
}

func errPermEnum() error {
	return refuse(util.ErrUnprocessableContent, "permissions", "enum", "one of %s", strings.Join(slithub_role_model.Permissions, ", "))
}

// PredefinedReadOnly is the refusal of an edit of a predefined role.
func PredefinedReadOnly() error { return errPredefinedRO }

// isAuditor is the auditor class of the doer (013 Rule 2).
func isAuditor(ctx context.Context, u *user_model.User) bool {
	return slithub_role_model.IsAuditor(ctx, u)
}

// authority answers whether doer administers the scope (site administrator, organisation owner, repository
// administrator) and otherwise the doer's role grant there.
func authority(ctx context.Context, doer *user_model.User, s Scope) (full bool, g slithub_role_model.Grant, err error) {
	if doer == nil || doer.ID <= 0 {
		return false, g, nil
	}
	if doer.IsAdmin && barredFor(ctx, doer, s) { // BR-IAM-04-017: a barred instance owner is judged as a non-administrator
		c := *doer
		c.IsAdmin = false
		doer = &c
	}
	if doer.IsAdmin {
		return true, g, nil
	}
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		if full, err = grouprole.IsOwner(ctx, doer, s.ID); err != nil || full {
			return full, g, err
		}
		g, err = slithub_role_model.OrgGrant(ctx, s.ID, doer.ID)
	case slithub_role_model.ScopeRepo:
		p, err := access_model.GetDoerRepoPermission(ctx, s.Repo, doer)
		if err != nil || p.IsAdmin() {
			return err == nil, g, err
		}
		g, err = slithub_role_model.RepoGrant(ctx, s.Repo, doer)
		return false, g, err
	}
	return false, g, err
}

// may checks the auditor class first, then that doer administers the scope or holds permission p there.
func may(ctx context.Context, doer *user_model.User, s Scope, p string, refusal error) (bool, slithub_role_model.Grant, error) {
	if isAuditor(ctx, doer) {
		return false, slithub_role_model.Grant{}, errAuditorDoer
	}
	full, g, err := authority(ctx, doer, s)
	if err != nil {
		return false, g, err
	}
	if !full && !g.Has(p) {
		return false, g, refusal
	}
	return full, g, nil
}

// CanManage reports whether doer may define roles at the scope (pages use it to show the forms).
func CanManage(ctx context.Context, doer *user_model.User, s Scope) bool {
	_, _, err := may(ctx, doer, s, slithub_role_model.PermManageRoles, errManageRoles)
	return err == nil
}

func auditScope(ctx context.Context, s Scope) audit_model.EntityRef {
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		return audit.ScopeFromUserID(ctx, s.ID)
	case slithub_role_model.ScopeRepo:
		return audit.ScopeFromRepository(s.Repo)
	}
	return audit.ScopeSystem()
}

func roleFields(r *slithub_role_model.Role) map[string]any {
	return map[string]any{"id": r.ID, "scope": r.Scope, "owner_id": r.OwnerID, "name": r.Name, "base_role": r.BaseRole, "permissions": r.PermissionList()}
}

// limit is the registry limit of the scope, read at each create (R9), and the level word of the message.
func limit(ctx context.Context, s Scope) (key string, n int64, level string, err error) {
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		return registry.KeyRolesOrgMax, registry.Int(registry.KeyRolesOrgMax, slithub_team_model.OrgScope(s.ID)), "organisation", nil
	case slithub_role_model.ScopeRepo:
		rs, err := slithub_setting.ScopeOfRepo(ctx, s.Repo)
		if err != nil {
			return "", 0, "", err
		}
		return registry.KeyRolesRepoMax, registry.Int(registry.KeyRolesRepoMax, rs), "repository", nil
	}
	return registry.KeyRolesInstanceMax, registry.Int(registry.KeyRolesInstanceMax, registry.Scope{Kind: registry.ScopeInstance}), "instance", nil
}

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errNameRequired
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return "", errNameSize
	}
	return name, nil
}

func validBase(base string) (string, error) {
	b := strings.ToLower(strings.TrimSpace(base))
	if b == "auditor" {
		return "", errAuditorBase
	}
	if _, ok := slithub_role_model.Predefined(b); !ok {
		return "", errBaseEnum()
	}
	return b, nil
}

func validPerms(ps []string) ([]string, error) {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		p = strings.ToLower(strings.TrimSpace(p))
		if !slithub_role_model.ValidPermission(p) {
			return nil, errPermEnum()
		}
		out = append(out, p)
	}
	return out, nil
}

// CreateOptions are the fields of a new custom role.
type CreateOptions struct {
	Name        string
	BaseRole    string
	Permissions []string
}

// EditOptions are the changed fields of a custom role (nil keeps the value).
type EditOptions struct {
	Name        *string
	BaseRole    *string
	Permissions *[]string
}

// CreateRole defines a custom role at the scope (013 #1, #3, #4).
func CreateRole(ctx context.Context, doer *user_model.User, s Scope, opts CreateOptions) (*slithub_role_model.Role, error) {
	if s.Kind == slithub_role_model.ScopeInstance && (doer == nil || !doer.IsAdmin) {
		return nil, errManageRoles
	}
	if _, _, err := may(ctx, doer, s, slithub_role_model.PermManageRoles, errManageRoles); err != nil {
		return nil, err
	}
	name, err := validName(opts.Name)
	if err != nil {
		return nil, err
	}
	base, err := validBase(opts.BaseRole)
	if err != nil {
		return nil, err
	}
	perms, err := validPerms(opts.Permissions)
	if err != nil {
		return nil, err
	}
	r := &slithub_role_model.Role{Scope: s.Kind, OwnerID: s.ID, Name: name, BaseRole: base, CreatedBy: doer.ID}
	r.SetPermissions(perms)
	return r, db.WithTx(ctx, func(ctx context.Context) error {
		// shortcut: count then insert; parallel creates may overshoot by their number, a row lock is the upgrade.
		key, lim, level, err := limit(ctx, s)
		if err != nil {
			return err
		}
		n, err := slithub_role_model.CountRoles(ctx, s.Kind, s.ID)
		if err != nil {
			return err
		}
		if n >= lim {
			return refuse(util.ErrUnprocessableContent, "roles", key, "at most %d custom roles in this %s", lim, level)
		}
		if taken, err := slithub_role_model.NameTaken(ctx, s.Kind, s.ID, name, 0); err != nil || taken {
			return util.Iif(err != nil, err, errNameUnique)
		}
		if err := slithub_role_model.CreateRole(ctx, r); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleCreate, auditScope(ctx, s), nil, roleFields(r))
	})
}

// ownRole loads a custom role defined at the scope itself: an instance role elsewhere is read-only (403), a role of
// another scope does not exist here (404).
func ownRole(ctx context.Context, s Scope, id int64) (*slithub_role_model.Role, error) {
	r, err := slithub_role_model.GetRole(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Scope == slithub_role_model.ScopeInstance && s.Kind != slithub_role_model.ScopeInstance {
		return nil, errInstanceReadOnly
	}
	if r.Scope != s.Kind || r.OwnerID != s.ID {
		return nil, slithub_role_model.ErrRoleNotExist
	}
	return r, nil
}

// mayEdit loads a custom role of the scope for an edit or delete. A doer who holds manage_roles without
// administering the scope may touch only a role within his own grant (checkCap, SEC-S29e): a role already
// assigned would otherwise carry a raised base role or permission to every assignee at once.
func mayEdit(ctx context.Context, doer *user_model.User, s Scope, id int64) (bool, slithub_role_model.Grant, *slithub_role_model.Role, error) {
	if s.Kind == slithub_role_model.ScopeInstance && (doer == nil || !doer.IsAdmin) {
		return false, slithub_role_model.Grant{}, nil, errManageRoles
	}
	full, g, err := may(ctx, doer, s, slithub_role_model.PermManageRoles, errManageRoles)
	if err != nil {
		return false, g, nil, err
	}
	r, err := ownRole(ctx, s, id)
	if err != nil {
		return false, g, nil, err
	}
	return full, g, r, checkCap(full, g, r.Row())
}

// UpdateRole changes a custom role of the scope.
func UpdateRole(ctx context.Context, doer *user_model.User, s Scope, id int64, opts EditOptions) (*slithub_role_model.Role, error) {
	full, g, r, err := mayEdit(ctx, doer, s, id)
	if err != nil {
		return nil, err
	}
	before := roleFields(r)
	if opts.Name != nil {
		if r.Name, err = validName(*opts.Name); err != nil {
			return nil, err
		}
	}
	if opts.BaseRole != nil {
		if r.BaseRole, err = validBase(*opts.BaseRole); err != nil {
			return nil, err
		}
	}
	if opts.Permissions != nil {
		ps, err := validPerms(*opts.Permissions)
		if err != nil {
			return nil, err
		}
		r.SetPermissions(ps)
	}
	if err := checkCap(full, g, r.Row()); err != nil {
		return nil, err
	}
	return r, db.WithTx(ctx, func(ctx context.Context) error {
		if taken, err := slithub_role_model.NameTaken(ctx, r.Scope, r.OwnerID, r.Name, r.ID); err != nil || taken {
			return util.Iif(err != nil, err, errNameUnique)
		}
		if err := slithub_role_model.UpdateRole(ctx, r); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleUpdate, auditScope(ctx, s), before, roleFields(r))
	})
}

// DeleteRole deletes a custom role of the scope with its assignments.
func DeleteRole(ctx context.Context, doer *user_model.User, s Scope, id int64) error {
	_, _, r, err := mayEdit(ctx, doer, s, id)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		n, err := slithub_role_model.DeleteRole(ctx, r.ID)
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRoleDelete, auditScope(ctx, s), roleFields(r), map[string]any{"removed_assignments": n})
	})
}

// visibleRoles are the custom roles listed and assignable at the scope: instance roles everywhere, the roles of
// the organisation (also on its repositories) and the roles of the repository.
func visibleRoles(ctx context.Context, s Scope) ([]*slithub_role_model.Role, error) {
	out, err := slithub_role_model.ListRoles(ctx, slithub_role_model.ScopeInstance, 0)
	if err != nil {
		return nil, err
	}
	add := func(scope string, id int64) error {
		rs, err := slithub_role_model.ListRoles(ctx, scope, id)
		out = append(out, rs...)
		return err
	}
	switch s.Kind {
	case slithub_role_model.ScopeOrg:
		err = add(slithub_role_model.ScopeOrg, s.ID)
	case slithub_role_model.ScopeRepo:
		if err = s.Repo.LoadOwner(ctx); err == nil && s.Repo.Owner.IsOrganization() {
			err = add(slithub_role_model.ScopeOrg, s.Repo.OwnerID)
		}
		if err == nil {
			err = add(slithub_role_model.ScopeRepo, s.ID)
		}
	}
	return out, err
}

// VisibleRoles is visibleRoles for the pages.
func VisibleRoles(ctx context.Context, s Scope) ([]*slithub_role_model.Role, error) {
	return visibleRoles(ctx, s)
}

// OwnRoles are the custom roles defined at the scope itself (the pages list them with a delete button).
func OwnRoles(ctx context.Context, s Scope) ([]*slithub_role_model.Role, error) {
	return slithub_role_model.ListRoles(ctx, s.Kind, s.ID)
}

// ListRoles lists the nine predefined rows (rank order) and the custom roles visible at the scope.
func ListRoles(ctx context.Context, s Scope) ([]*api.SlithubRole, error) {
	customs, err := visibleRoles(ctx, s)
	if err != nil {
		return nil, err
	}
	out := make([]*api.SlithubRole, 0, len(customs)+len(slithub_role_model.Matrix()))
	for _, r := range slithub_role_model.Matrix() {
		out = append(out, ToAPIRow(r))
	}
	for _, c := range customs {
		out = append(out, ToAPI(c))
	}
	return out, nil
}

var unitNames = map[unit.Type]string{
	unit.TypeCode: "code", unit.TypeIssues: "issues", unit.TypePullRequests: "pulls", unit.TypeReleases: "releases",
	unit.TypeWiki: "wiki", unit.TypeProjects: "projects", unit.TypePackages: "packages", unit.TypeActions: "actions",
}

func apiUnits(r slithub_role_model.Row) map[string]string {
	m := make(map[string]string, len(slithub_role_model.MatrixUnits))
	for _, t := range slithub_role_model.MatrixUnits {
		m[unitNames[t]] = r.UnitMode(t).ToString()
	}
	return m
}

// ToAPIRow converts a predefined row (id 0, scope predefined).
func ToAPIRow(r slithub_role_model.Row) *api.SlithubRole {
	return &api.SlithubRole{Key: r.Key, Name: r.Label, Scope: "predefined", BaseRole: r.Key, Permissions: slices.Clone(r.Perms),
		Units: apiUnits(r), AccessMode: r.Mode.ToString()}
}

// ToAPI converts a custom role.
func ToAPI(c *slithub_role_model.Role) *api.SlithubRole {
	row := c.Row()
	created, updated := c.CreatedUnix.AsTime().UTC(), c.UpdatedUnix.AsTime().UTC()
	return &api.SlithubRole{ID: c.ID, Name: c.Name, Scope: c.Scope, OwnerID: c.OwnerID, BaseRole: c.BaseRole,
		Permissions: append([]string{}, c.PermissionList()...), Units: apiUnits(row), AccessMode: row.Mode.ToString(),
		Created: &created, Updated: &updated}
}

// RoleRef is a predefined key or a custom role ID taken from a path segment or a form value.
type RoleRef struct {
	Key string
	ID  int64
}

// String is the audit form of the reference: the key, or role:<id>.
func (r RoleRef) String() string {
	if r.ID > 0 {
		return "role:" + strconv.FormatInt(r.ID, 10)
	}
	return r.Key
}

// ParseRef parses a path segment or form value: a custom role ID, role:<id>, or a predefined key or alias.
func ParseRef(s string) (RoleRef, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "role:")
	if id, err := strconv.ParseInt(s, 10, 64); err == nil && id > 0 {
		return RoleRef{ID: id}, true
	}
	if key, ok := slithub_role_model.ParseRoleKey(s); ok {
		return RoleRef{Key: key}, true
	}
	return RoleRef{}, false
}

// rowAt resolves the reference at the scope: a predefined row, or a custom role visible there. A repository role
// on an organisation is a 422 (scope), any other role not visible there is a 404.
func rowAt(ctx context.Context, s Scope, ref RoleRef) (slithub_role_model.Row, error) {
	if ref.ID <= 0 {
		return slithub_role_model.RowOf(ctx, ref.Key, 0)
	}
	r, err := slithub_role_model.GetRole(ctx, ref.ID)
	if err != nil {
		return slithub_role_model.Row{}, err
	}
	ok := false
	switch r.Scope {
	case slithub_role_model.ScopeInstance:
		ok = true
	case slithub_role_model.ScopeOrg:
		ok = (s.Kind == slithub_role_model.ScopeOrg && r.OwnerID == s.ID) || (s.Kind == slithub_role_model.ScopeRepo && r.OwnerID == s.Repo.OwnerID)
	case slithub_role_model.ScopeRepo:
		if s.Kind == slithub_role_model.ScopeOrg && s.ID != 0 {
			if repo, err := repo_model.GetRepositoryByID(ctx, r.OwnerID); err == nil && repo.OwnerID == s.ID {
				return slithub_role_model.Row{}, errRepoRoleScope
			}
		}
		ok = s.Kind == slithub_role_model.ScopeRepo && r.OwnerID == s.ID
	}
	if !ok {
		return slithub_role_model.Row{}, slithub_role_model.ErrRoleNotExist
	}
	return r.Row(), nil
}
