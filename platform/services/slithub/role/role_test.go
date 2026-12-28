// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share_model "gitea.dev/models/slithub/share"
	slithub_userclass "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	saml_source "gitea.dev/services/auth/source/saml"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/internal/rolexpiry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

// fixtures: user 1 is a site administrator, user 2 owns organisation 3, repo 3 is a private repository of
// organisation 3, users 8 and 12 have no path to it.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	orgMember(t, 3, 8, 12) // X13-51: organisation-scope user assignees are members
}

// orgMember adds org_user rows (no team, so no repository access).
func orgMember(t *testing.T, orgID int64, uids ...int64) {
	t.Helper()
	for _, uid := range uids {
		require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{OrgID: orgID, UID: uid}))
	}
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func orgRepo(t *testing.T) *repo_model.Repository {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
}

func mustCreate(t *testing.T, doer *user_model.User, s Scope, name, base string, perms ...string) *slithub_role_model.Role {
	t.Helper()
	r, err := CreateRole(t.Context(), doer, s, CreateOptions{Name: name, BaseRole: base, Permissions: perms})
	require.NoError(t, err)
	return r
}

func TestCreateLimit(t *testing.T) {
	prepare(t)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyRolesOrgMax, Value: int64(2)}})
	t.Cleanup(func() { registry.Replace(nil) })
	admin := user(t, 1)
	mustCreate(t, admin, OrgScope(3), "a", "developer")
	mustCreate(t, admin, OrgScope(3), "b", "developer")
	_, err := CreateRole(t.Context(), admin, OrgScope(3), CreateOptions{Name: "c", BaseRole: "developer"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "roles.org_max")
	_, err = CreateRole(t.Context(), admin, OrgScope(3), CreateOptions{Name: "A", BaseRole: "guest"})
	require.Error(t, err)
}

func TestInstanceLimit(t *testing.T) {
	prepare(t)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRolesInstanceMax, Value: int64(1)}})
	t.Cleanup(func() { registry.Replace(nil) })
	mustCreate(t, user(t, 1), InstanceScope(), "i1", "reporter")
	_, err := CreateRole(t.Context(), user(t, 1), InstanceScope(), CreateOptions{Name: "i2", BaseRole: "reporter"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "roles.instance_max")
	_, err = CreateRole(t.Context(), user(t, 2), InstanceScope(), CreateOptions{Name: "i3", BaseRole: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "only a site administrator defines instance roles")
}

func TestManageRolesCannotAssign(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	mgr := mustCreate(t, user(t, 1), OrgScope(3), "mgr", "minimal", slithub_role_model.PermManageRoles)
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: mgr.ID}))
	created, err := CreateRole(ctx, user(t, 8), OrgScope(3), CreateOptions{Name: "made-by-mgr", BaseRole: "developer"})
	require.NoError(t, err, "013 #4")
	err = Assign(ctx, user(t, 8), OrgScope(3), Principal{Type: "user", Name: "no-such-user"}, RoleRef{ID: created.ID})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "013 #5: refused before the assignee lookup")
	assert.Contains(t, err.Error(), "rule assign_roles")
}

func TestAssignCapsRank(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	asg := mustCreate(t, user(t, 1), OrgScope(3), "assigner", "reporter", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: asg.ID}))
	to := Principal{Type: "user", Name: user(t, 12).Name}
	require.NoError(t, Assign(ctx, user(t, 8), OrgScope(3), to, RoleRef{Key: "guest"}), "below his own rank")
	err := Assign(ctx, user(t, 8), OrgScope(3), to, RoleRef{Key: "developer"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule assign_cap")
	err = Assign(ctx, user(t, 8), OrgScope(3), to, RoleRef{Key: "maintain"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestInstanceRoleReadOnlyInOrg(t *testing.T) {
	prepare(t)
	inst := mustCreate(t, user(t, 1), InstanceScope(), "inst", "developer")
	name := "x"
	_, err := UpdateRole(t.Context(), user(t, 1), OrgScope(3), inst.ID, EditOptions{Name: &name})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "instance_role_read_only")
	require.ErrorIs(t, DeleteRole(t.Context(), user(t, 1), OrgScope(3), inst.ID), util.ErrPermissionDenied)
	list, err := ListRoles(t.Context(), OrgScope(3))
	require.NoError(t, err)
	assert.Len(t, list, 10)
	assert.Equal(t, "instance", list[9].Scope)
}

func TestRepoRoleScope(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	rr := mustCreate(t, user(t, 1), RepoScope(orgRepo(t)), "repo-only", "developer")
	err := Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: rr.ID})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	other := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32})
	err = Assign(ctx, user(t, 1), RepoScope(other), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: rr.ID})
	require.ErrorIs(t, err, util.ErrNotExist)
}

func TestAuditorRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_userclass.SetAuditorRow(ctx, 8, true))
	_, err := CreateRole(ctx, user(t, 8), OrgScope(3), CreateOptions{Name: "n", BaseRole: "guest"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "auditor_class")
	err = Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{Key: "guest"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	_, err = CreateRole(ctx, user(t, 1), OrgScope(3), CreateOptions{Name: "n", BaseRole: "auditor"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "auditor_not_base")
}

func TestRoleAuditEvents(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	r := mustCreate(t, admin, OrgScope(3), "audited", "developer")
	name := "audited2"
	_, err := UpdateRole(ctx, admin, OrgScope(3), r.ID, EditOptions{Name: &name})
	require.NoError(t, err)
	p := Principal{Type: "user", Name: user(t, 8).Name}
	require.NoError(t, Assign(ctx, admin, OrgScope(3), p, RoleRef{ID: r.ID}))
	require.NoError(t, Unassign(ctx, admin, OrgScope(3), p, RoleRef{ID: r.ID}))
	require.NoError(t, DeleteRole(ctx, admin, OrgScope(3), r.ID))
	for _, a := range []audit_model.Action{ActionRoleCreate, ActionRoleUpdate, ActionRoleAssign, ActionRoleUnassign, ActionRoleDelete} {
		n, err := db.GetEngine(ctx).Where("action = ?", string(a)).Count(new(audit_model.Event))
		require.NoError(t, err)
		assert.Positive(t, n, string(a))
	}
}

func TestCollaboratorRoleStorage(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	u := user(t, 8)
	collab := func() (bool, perm.AccessMode) {
		c, has, err := db.Get[repo_model.Collaboration](ctx, builder.Eq{"repo_id": repo.ID, "user_id": u.ID})
		require.NoError(t, err)
		if !has {
			return false, perm.AccessModeNone
		}
		return true, c.Mode
	}
	row := func() *slithub_role_model.Assignment {
		a, err := slithub_role_model.GetAssignment(ctx, "repo", repo.ID, "user", u.ID)
		require.NoError(t, err)
		return a
	}
	require.NoError(t, SetCollaboratorRole(ctx, user(t, 1), repo, u, "triage", 0))
	has, mode := collab()
	assert.True(t, has)
	assert.Equal(t, perm.AccessModeRead, mode)
	require.NotNil(t, row())
	require.NoError(t, SetCollaboratorRole(ctx, user(t, 1), repo, u, "guest", 0))
	has, _ = collab()
	assert.False(t, has, "guest has no code access")
	require.NotNil(t, row())
	_, removed, err := ClearCollaboratorRole(ctx, user(t, 1), repo, u, nil)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Nil(t, row())
}

func TestMayManageDeployTokens(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	ok, err := MayManageDeployTokens(ctx, user(t, 8), repo)
	require.NoError(t, err)
	assert.False(t, ok)
	r := mustCreate(t, user(t, 1), OrgScope(3), "deployer", "developer", slithub_role_model.PermManageDeployTokens)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: r.ID}))
	ok, err = MayManageDeployTokens(ctx, user(t, 8), repo)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = MayManageDeployTokens(ctx, user(t, 1), repo)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestEditCapsManager(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	mgr := mustCreate(t, admin, OrgScope(3), "mgr", "minimal", slithub_role_model.PermManageRoles)
	require.NoError(t, Assign(ctx, admin, OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: mgr.ID}))
	dev := mustCreate(t, admin, OrgScope(3), "dev", "developer")
	require.NoError(t, Assign(ctx, admin, OrgScope(3), Principal{Type: "user", Name: user(t, 12).Name}, RoleRef{ID: dev.ID}))
	owner := "owner"
	_, err := UpdateRole(ctx, user(t, 8), OrgScope(3), dev.ID, EditOptions{BaseRole: &owner})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "SEC-S29e: no raise of an assigned role")
	assert.Contains(t, err.Error(), "rule assign_cap")
	more := []string{slithub_role_model.PermManageRoles, slithub_role_model.PermAssignRoles}
	_, err = UpdateRole(ctx, user(t, 8), OrgScope(3), mgr.ID, EditOptions{Permissions: &more})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "SEC-S29e: no permission he lacks, own role included")
	require.ErrorIs(t, DeleteRole(ctx, user(t, 8), OrgScope(3), dev.ID), util.ErrPermissionDenied)
	name := "mgr2"
	_, err = UpdateRole(ctx, user(t, 8), OrgScope(3), mgr.ID, EditOptions{Name: &name})
	require.NoError(t, err, "an edit within his grant")
	got, err := slithub_role_model.GetRole(ctx, dev.ID)
	require.NoError(t, err)
	assert.Equal(t, "developer", got.BaseRole)
}

func TestAssignCapsReplacedRole(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	asg := mustCreate(t, admin, OrgScope(3), "assigner", "reporter", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, admin, OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: asg.ID}))
	to := Principal{Type: "user", Name: user(t, 12).Name}
	require.NoError(t, Assign(ctx, admin, OrgScope(3), to, RoleRef{Key: "owner"}))
	err := Assign(ctx, user(t, 8), OrgScope(3), to, RoleRef{Key: "guest"})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "no Guest over an Owner row")
	assert.Contains(t, err.Error(), "rule assign_cap")
	repo := orgRepo(t)
	require.NoError(t, Assign(ctx, admin, RepoScope(repo), to, RoleRef{Key: "owner"}))
	err = Assign(ctx, user(t, 8), RepoScope(repo), to, RoleRef{Key: "guest"})
	require.ErrorIs(t, err, util.ErrPermissionDenied, "no Guest over an admin collaborator")
	err = SetCollaboratorRole(ctx, user(t, 8), repo, user(t, 12), "guest", 0)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	c, err := repo_model.IsCollaborator(ctx, repo.ID, 12)
	require.NoError(t, err)
	assert.True(t, c, "the admin collaboration stays")
	require.NoError(t, Assign(ctx, admin, RepoScope(repo), Principal{Type: "user", Name: user(t, 4).Name}, RoleRef{Key: "guest"}))
	require.NoError(t, Assign(ctx, user(t, 8), RepoScope(repo), Principal{Type: "user", Name: user(t, 4).Name}, RoleRef{Key: "reporter"}), "replacing a lower role stays allowed")
}

func countAction(t *testing.T, a audit_model.Action) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(a)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// X12-31: the cap check of a collaborator role clear runs inside the delete transaction.
func TestClearCollaboratorRoleCapInsideTx(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	asg := mustCreate(t, user(t, 1), RepoScope(repo), "repo-assigner", "reporter", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), RepoScope(repo), Principal{Type: "user", Name: user(t, 12).Name}, RoleRef{ID: asg.ID}))
	require.NoError(t, SetCollaboratorRole(ctx, user(t, 1), repo, user(t, 8), "maintain", 0))
	_, removed, err := ClearCollaboratorRole(ctx, user(t, 12), repo, user(t, 8), nil)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule assign_cap")
	assert.False(t, removed)
	a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, 8)
	require.NoError(t, err)
	assert.NotNil(t, a, "the maintain row stays")
	assert.Zero(t, countAction(t, ActionRoleUnassign))
}

// X12-33: the role row stays when the upstream collaborator change refuses.
func TestClearCollaboratorRoleKeepsRowWhenUpstreamRefuses(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	u8 := user(t, 8)
	require.NoError(t, SetCollaboratorRole(ctx, user(t, 1), repo, u8, "triage", 0))
	collab := func() (bool, perm.AccessMode) {
		c, has, err := db.Get[repo_model.Collaboration](ctx, builder.Eq{"repo_id": repo.ID, "user_id": u8.ID})
		require.NoError(t, err)
		if !has {
			return false, perm.AccessModeNone
		}
		return true, c.Mode
	}
	row := func() *slithub_role_model.Assignment {
		a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, u8.ID)
		require.NoError(t, err)
		return a
	}
	_, removed, err := ClearCollaboratorRole(ctx, user(t, 1), repo, u8, func(context.Context) error { return user_model.ErrBlockedUser })
	require.ErrorIs(t, err, user_model.ErrBlockedUser)
	assert.False(t, removed)
	assert.NotNil(t, row(), "the role row is rolled back")
	has, mode := collab()
	assert.True(t, has)
	assert.Equal(t, perm.AccessModeRead, mode)
	assert.Zero(t, countAction(t, ActionRoleUnassign))

	_, removed, err = ClearCollaboratorRole(ctx, user(t, 1), repo, u8, func(ctx context.Context) error {
		return repo_service.DeleteCollaboration(ctx, repo, u8)
	})
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Nil(t, row())
	has, _ = collab()
	assert.False(t, has)
	assert.EqualValues(t, 1, countAction(t, ActionRoleUnassign))
}

// X12-34: organisation role management ignores the roles of a user blocked by the organisation two-factor rule.
func TestOrgRolesRefuseTwoFactorBlocked(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	mgr := mustCreate(t, user(t, 1), OrgScope(3), "x12b-mgr", "developer", slithub_role_model.PermManageRoles, slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: mgr.ID}))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	roles, err := db.GetEngine(ctx).Count(new(slithub_role_model.Role))
	require.NoError(t, err)
	creates, assigns := countAction(t, ActionRoleCreate), countAction(t, ActionRoleAssign)

	_, err = CreateRole(ctx, user(t, 8), OrgScope(3), CreateOptions{Name: "by-blocked", BaseRole: "guest"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule manage_roles")
	err = Assign(ctx, user(t, 8), OrgScope(3), Principal{Type: "user", Name: user(t, 12).Name}, RoleRef{Key: "guest"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule assign_roles")

	after, err := db.GetEngine(ctx).Count(new(slithub_role_model.Role))
	require.NoError(t, err)
	assert.Equal(t, roles, after, "no role row")
	assert.Equal(t, creates, countAction(t, ActionRoleCreate))
	assert.Equal(t, assigns, countAction(t, ActionRoleAssign))
}

// X13-14: a custom role is assigned to an invited group only within the share's max_role row.
func TestAssignGroupShareCapSubset(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, db.Insert(ctx, &slithub_share_model.Share{Kind: slithub_share_model.KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "maintain"}))
	da := mustCreate(t, user(t, 1), RepoScope(repo), "dev-assign", "developer", slithub_role_model.PermAssignRoles)
	err := Assign(ctx, user(t, 1), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 3}, RoleRef{ID: da.ID})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "role: rule share_cap: the role is above the share maximum role maintain")
	rt := mustCreate(t, user(t, 1), RepoScope(repo), "rep-tokens", "reporter", slithub_role_model.PermManageDeployTokens)
	require.NoError(t, Assign(ctx, user(t, 1), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 3}, RoleRef{ID: rt.ID}))
}

// X13-26: an assignment ID deleted through another role is not found.
func TestUnassignByIDOtherRole(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	ra := mustCreate(t, user(t, 1), OrgScope(3), "role-a", "guest")
	rb := mustCreate(t, user(t, 1), OrgScope(3), "role-b", "guest")
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: ra.ID}))
	a, err := slithub_role_model.GetAssignment(ctx, "org", 3, "user", 8)
	require.NoError(t, err)
	require.NotNil(t, a)
	require.ErrorIs(t, UnassignByID(ctx, user(t, 2), OrgScope(3), RoleRef{ID: rb.ID}, a.ID), util.ErrNotExist)
	still, err := slithub_role_model.GetAssignmentByID(ctx, a.ID)
	require.NoError(t, err)
	require.NotNil(t, still, "the row stays")
	before := countAction(t, ActionRoleUnassign)
	require.NoError(t, UnassignByID(ctx, user(t, 2), OrgScope(3), RoleRef{ID: ra.ID}, a.ID))
	assert.Equal(t, before+1, countAction(t, ActionRoleUnassign))

	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: "user", PrincipalID: 12, RoleKey: "developer", CreatedBy: 1})
	require.NoError(t, err)
	inst, err := slithub_role_model.GetAssignment(ctx, "org", 3, "user", 12)
	require.NoError(t, err)
	dev, ok := ParseRef("developer")
	require.True(t, ok)
	require.ErrorIs(t, UnassignByID(ctx, user(t, 1), InstanceScope(), RoleRef{Key: "reporter"}, inst.ID), util.ErrNotExist)
	require.NoError(t, UnassignByID(ctx, user(t, 1), InstanceScope(), dev, inst.ID))
}

// X13-48: the expiry path is wired through the internal package.
func TestExpireHookSet(t *testing.T) {
	assert.NotNil(t, rolexpiry.ExpireCollaboratorRole)
}

// X13-50: a delegated holder may not assign a role to himself.
func TestNoSelfAssignForDelegated(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	h := mustCreate(t, user(t, 1), OrgScope(3), "holder", "developer", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: h.ID}))
	self := Principal{Type: "user", Name: user(t, 8).Name}
	err := Assign(ctx, user(t, 8), OrgScope(3), self, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule self_assign")
	a, err := slithub_role_model.GetAssignment(ctx, "org", 3, "user", 8)
	require.NoError(t, err)
	assert.Equal(t, h.ID, a.RoleID, "the holder row is unchanged")
	err = Assign(ctx, user(t, 8), RepoScope(orgRepo(t)), self, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule self_assign")
	a, err = slithub_role_model.GetAssignment(ctx, "repo", 3, "user", 8)
	require.NoError(t, err)
	assert.Nil(t, a, "no repository row")
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 2).Name}, RoleRef{Key: "reporter"}), "the owner assigns himself")
}

func addSAMLSource(t *testing.T, name string, orgID int64) {
	t.Helper()
	require.NoError(t, auth_model.CreateSource(t.Context(), &auth_model.Source{Type: auth_model.SAML, Name: name, IsActive: true, Cfg: &saml_source.Source{OrgID: orgID}}))
}

// X13-51: directory groups of instance sources and of the organisation's own SAML sources only.
func CheckDirGroupOwnSourceOnly(t *testing.T, src *auth_model.Source) {
	prepare(t)
	ctx := t.Context()
	addSAMLSource(t, "saml-other", 6)
	addSAMLSource(t, "saml-own", 3)
	require.NoError(t, auth_model.CreateSource(ctx, src))
	_, err := AssignDirGroup(ctx, user(t, 1), OrgScope(3), "saml-other", "g", RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	_, errUnknown := AssignDirGroup(ctx, user(t, 1), OrgScope(3), "no-such-source", "g", RoleRef{Key: "reporter"})
	require.Error(t, errUnknown)
	assert.Equal(t, errUnknown.Error(), err.Error(), "D-169: a foreign source answers as an unknown one")
	assert.NotContains(t, err.Error(), "own_source")
	assert.NotContains(t, err.Error(), "saml-other")
	assert.NotContains(t, err.Error(), user(t, 6).Name)
	n, err := db.GetEngine(ctx).Where("principal_type = ?", slithub_role_model.PrincipalDirGroup).Count(new(slithub_role_model.Assignment))
	require.NoError(t, err)
	assert.Zero(t, n)
	for _, src := range []string{"ldap-inst", "saml-own"} {
		_, err := AssignDirGroup(ctx, user(t, 1), OrgScope(3), src, "g", RoleRef{Key: "reporter"})
		require.NoError(t, err, src)
	}
	srcs, err := MappableSources(ctx, 3)
	require.NoError(t, err)
	names := make([]string, 0, len(srcs))
	for _, s := range srcs {
		names = append(names, s.Name)
	}
	assert.NotContains(t, names, "saml-other")
	assert.Contains(t, names, "saml-own")
}

// X13-51: an organisation-scope user assignee must be a member.
func TestOrgAssigneeMustBeMember(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	err := Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 5).Name}, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "user: rule org_member")
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{Key: "reporter"}))
}

// S32 6(b): an invited group is assigned a role only while it holds a share of the target.
func TestGroupAssignNeedsShare(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	err := Assign(ctx, user(t, 1), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 3}, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "group: rule share")
	require.NoError(t, db.Insert(ctx, &slithub_share_model.Share{Kind: slithub_share_model.KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "developer"}))
	require.NoError(t, Assign(ctx, user(t, 1), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 3}, RoleRef{Key: "reporter"}))
}

// S32 6(b): a delegated holder assigns an invited group no role above his own.
func TestGroupAssignCapped(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	require.NoError(t, db.Insert(ctx, &slithub_share_model.Share{Kind: slithub_share_model.KindRepo, TargetID: repo.ID, GroupID: 6, MaxRole: "owner"}))
	h := mustCreate(t, user(t, 1), OrgScope(3), "holder", "reporter", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: h.ID}))
	err := Assign(ctx, user(t, 8), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 6}, RoleRef{Key: "developer"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule assign_cap")
	a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalGroup, 6)
	require.NoError(t, err)
	assert.Nil(t, a)
}

// S32 6(b): an auditor neither assigns nor holds the new principal kinds.
func TestAuditorRefusedNewKinds(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_userclass.SetAuditorRow(ctx, 8, true))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, db.Insert(ctx, &slithub_share_model.Share{Kind: slithub_share_model.KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "developer"}))
	err := Assign(ctx, user(t, 8), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalGroup, GroupID: 3}, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "auditor_class")
	_, err = AssignDirGroup(ctx, user(t, 8), OrgScope(3), "any", "g", RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "auditor_class")
	require.ErrorIs(t, UnassignAll(ctx, user(t, 8), 3, Principal{Type: "user", Name: user(t, 12).Name}), util.ErrPermissionDenied)
}

// S32 6(b), 016 Rule 5: every role of a user on the organisation and its repositories is removed at once.
func TestUnassignAll(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	p := Principal{Type: "user", Name: user(t, 8).Name}
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), p, RoleRef{Key: "guest"}))
	require.NoError(t, Assign(ctx, user(t, 2), RepoScope(orgRepo(t)), p, RoleRef{Key: "triage"}))
	before := countAction(t, ActionRoleUnassign)
	require.NoError(t, UnassignAll(ctx, user(t, 2), 3, p))
	n, err := db.GetEngine(ctx).Where("principal_type = ? AND principal_id = ?", "user", 8).Count(new(slithub_role_model.Assignment))
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, before+2, countAction(t, ActionRoleUnassign))
}

// S32 6(b), A-138: an assignment on a private repository the reader cannot see is listed without its name.
func TestAssignmentListMasksPrivateRepo(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	mgr := mustCreate(t, user(t, 1), OrgScope(3), "lister-mgr", "minimal", slithub_role_model.PermManageRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: mgr.ID}))
	require.NoError(t, Assign(ctx, user(t, 1), RepoScope(orgRepo(t)), Principal{Type: "user", Name: user(t, 12).Name}, RoleRef{Key: "guest"}))
	find := func(doer int64) (string, bool) {
		rows, _, err := ListRoleAssignments(ctx, user(t, doer), OrgScope(3), RoleRef{Key: "guest"}, db.ListOptions{})
		require.NoError(t, err)
		for _, r := range rows {
			if r.TargetType == slithub_role_model.ScopeRepo && r.TargetID == 3 && r.PrincipalID == 12 {
				return r.Target, r.TargetPrivate
			}
		}
		t.Fatalf("row not listed for doer %d", doer)
		return "", false
	}
	name, masked := find(8)
	assert.True(t, masked, "the minimal-based holder cannot read repository 3")
	assert.Empty(t, name)
	name, masked = find(1)
	assert.False(t, masked)
	assert.Equal(t, "org3/repo3", name)
}

// D-146 (X15-22 a): a delegated assigner is capped on every axis of the matrix row, not by base rank alone.
func TestDelegatedCapByUnitModes(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, to := user(t, 1), Principal{Type: "user", Name: user(t, 12).Name}
	for _, c := range []struct {
		base, give string
		ok         bool
	}{
		{slithub_role_model.KeyReporter, slithub_role_model.KeyPlanner, false},
		{slithub_role_model.KeySecurityManager, slithub_role_model.KeyTriage, false},
		{slithub_role_model.KeyMaintain, slithub_role_model.KeyDeveloper, true},
	} {
		h := mustCreate(t, admin, OrgScope(3), "holder-"+c.base, c.base, slithub_role_model.PermAssignRoles)
		require.NoError(t, Assign(ctx, admin, OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: h.ID}))
		err := Assign(ctx, user(t, 8), OrgScope(3), to, RoleRef{Key: c.give})
		if c.ok {
			require.NoError(t, err, "%s gives %s", c.base, c.give)
			continue
		}
		require.ErrorIs(t, err, util.ErrPermissionDenied, "%s gives %s", c.base, c.give)
		assert.Contains(t, err.Error(), "role: rule assign_cap")
	}
}

func setTeamAccess(t *testing.T, on bool) {
	t.Helper()
	_, err := db.GetEngine(t.Context()).ID(3).Cols("repo_admin_change_team_access").Update(&user_model.User{RepoAdminChangeTeamAccess: on})
	require.NoError(t, err)
}

// D-147 (X15-22 b): the organisation switch on repository administrators changing team access governs team rows.
func TestTeamAccessSwitchHonoured(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	team := Principal{Type: slithub_role_model.PrincipalTeam, TeamID: 2}
	countTeamRows := func() int64 {
		n, err := db.GetEngine(ctx).Where("principal_type = ? AND principal_id = ?", slithub_role_model.PrincipalTeam, 2).Count(new(slithub_role_model.Assignment))
		require.NoError(t, err)
		return n
	}
	setTeamAccess(t, false)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, user(t, 12), perm.AccessModeAdmin))
	holder := mustCreate(t, user(t, 1), OrgScope(3), "team-holder", slithub_role_model.KeyDeveloper, slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: holder.ID}))

	err := Assign(ctx, user(t, 12), RepoScope(repo), team, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "team: rule team_access")
	require.NoError(t, Assign(ctx, user(t, 2), RepoScope(repo), team, RoleRef{Key: "reporter"}), "the owner passes")
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), team, RoleRef{Key: "guest"}))
	err = Unassign(ctx, user(t, 12), RepoScope(repo), team, RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "team: rule team_access")
	err = UnassignAll(ctx, user(t, 12), 3, team)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule assign_roles")
	err = UnassignAll(ctx, user(t, 8), 3, team)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "team: rule team_access")
	assert.EqualValues(t, 2, countTeamRows(), "nothing deleted")

	setTeamAccess(t, true)
	require.NoError(t, Assign(ctx, user(t, 12), RepoScope(orgRepo(t)), team, RoleRef{Key: "reporter"}), "switch on: the repository administrator passes")
	require.NoError(t, UnassignAll(ctx, user(t, 8), 3, team), "switch on: the delegated holder passes")
	assert.Zero(t, countTeamRows())
}

// D-169: a SAML source of another organisation answers as an unknown one.
func TestDirGroupForeignSourceAnswersUnknown(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	addSAMLSource(t, "saml-other", 6)
	_, errForeign := MappableSource(ctx, "saml-other", 3)
	_, errUnknown := MappableSource(ctx, "no-such-source", 3)
	require.ErrorIs(t, errForeign, util.ErrUnprocessableContent)
	require.ErrorIs(t, errUnknown, util.ErrUnprocessableContent)
	assert.Equal(t, errUnknown.Error(), errForeign.Error())
}

// X21a finding 14: the removal by row ID honours the organisation switch on team access.
func TestUnassignByIDTeamAccess(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := orgRepo(t)
	setTeamAccess(t, false)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, user(t, 12), perm.AccessModeAdmin))
	holder := mustCreate(t, user(t, 1), OrgScope(3), "team-holder", slithub_role_model.KeyDeveloper, slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: holder.ID}))
	require.NoError(t, Assign(ctx, user(t, 2), RepoScope(repo), Principal{Type: slithub_role_model.PrincipalTeam, TeamID: 2}, RoleRef{Key: "reporter"}))
	a, err := slithub_role_model.GetAssignment(ctx, "repo", repo.ID, slithub_role_model.PrincipalTeam, 2)
	require.NoError(t, err)
	require.NotNil(t, a)
	ref := RoleRef{Key: "reporter"}

	require.ErrorIs(t, UnassignByID(ctx, user(t, 12), RepoScope(orgRepo(t)), ref, a.ID), errTeamAccess)
	require.ErrorIs(t, UnassignByID(ctx, user(t, 8), OrgScope(3), ref, a.ID), errTeamAccess)
	still, err := slithub_role_model.GetAssignmentByID(ctx, a.ID)
	require.NoError(t, err)
	require.NotNil(t, still, "the row stays")
	require.NoError(t, UnassignByID(ctx, user(t, 2), RepoScope(orgRepo(t)), ref, a.ID), "the owner removes it")
}

// X21a finding 17: a barred instance owner does not manage deploy tokens through the administrator flag.
func TestMayManageDeployTokensBarredOwner(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1) // not a member of organisation 3
	ok, err := MayManageDeployTokens(ctx, admin, orgRepo(t))
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeInstance,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 1, RoleKey: slithub_role_model.KeyInstanceOwnerMark, CreatedBy: 2})
	require.NoError(t, err)
	ok, err = MayManageDeployTokens(ctx, admin, orgRepo(t))
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestRepoPermissionRoleName(t *testing.T) { // slithub: BR-MIG-04-015
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	for uid, key := range map[int64]string{5: slithub_role_model.KeyMaintain, 8: "triage"} {
		require.NoError(t, db.Insert(ctx, &slithub_role_model.Assignment{
			TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: uid, RoleKey: key,
		}))
	}
	name := func(uid int64, mode perm.AccessMode) string {
		got, err := PermissionRoleName(ctx, repo, uid, mode)
		require.NoError(t, err)
		return got
	}
	assert.Equal(t, "maintain", name(5, perm.AccessModeWrite))
	assert.Empty(t, name(5, perm.AccessModeAdmin), "maintain together with an administrator team")
	assert.Empty(t, name(8, perm.AccessModeWrite), "triage")
}
