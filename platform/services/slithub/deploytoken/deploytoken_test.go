// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func status(t *testing.T, err error) int {
	e, ok := AsError(err)
	require.True(t, ok, "a refusal, got %v", err)
	return e.Status
}

func TestCreateProjectNeedsManager(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4}) // owned by user5, user4 writes
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	_, err := CreateForRepo(ctx, writer, repo, Options{Name: "w", Scopes: []string{"read_repository"}})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	tok, err := CreateForRepo(ctx, owner, repo, Options{Name: "o", Username: "ci-user", Scopes: []string{"read_repository", "write_repository"}})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tok.Key.Token, "gdt_"))
	assert.Equal(t, "ci-user", tok.Username())
	_, err = CreateForRepo(ctx, owner, repo, Options{Name: "bad", Username: "a b", Scopes: []string{"read_repository"}})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	list, total, err := ListForRepo(ctx, owner, repo, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Empty(t, list[0].Key.Token, "a list never holds the value")
	assert.Equal(t, http.StatusNotFound, status(t, DeleteForRepo(ctx, owner, repo, 999999)))
	require.NoError(t, DeleteForRepo(ctx, owner, repo, tok.Key.ID))
}

func TestCreateGroupNeedsOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := CreateForOrg(ctx, member, org, Options{Name: "m", Scopes: []string{"read_repository"}})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	tok, err := CreateForOrg(ctx, owner, org, Options{Name: "g", Scopes: []string{"read_repository"}})
	require.NoError(t, err)
	assert.Zero(t, tok.Key.RepoID)
	_, err = CreateForOrg(ctx, owner, org, Options{Name: "g", Scopes: []string{"read_repository"}})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	list, total, err := ListForOrg(ctx, owner, org, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, "g", list[0].Key.Name)
	assert.Equal(t, http.StatusForbidden, status(t, DeleteForOrg(ctx, member, org, tok.Key.ID)))
	require.NoError(t, DeleteForOrg(ctx, owner, org, tok.Key.ID))
	assert.Equal(t, http.StatusNotFound, status(t, DeleteForOrg(ctx, owner, org, tok.Key.ID)))
}

func TestRegistryScopesAccepted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	for _, s := range []string{"read_package_registry", "write_container_registry", "read_virtual_registry", "write_virtual_registry"} {
		tok, err := CreateForRepo(ctx, owner, repo, Options{Name: "r" + s, Scopes: []string{s}})
		require.NoError(t, err, s)
		assert.Equal(t, []string{s}, tok.Scopes())
		assert.Equal(t, perm.AccessModeNone, tok.Key.Mode, "registry-only: no code access")
	}
	_, err := CreateForRepo(ctx, owner, repo, Options{Name: "bogus", Scopes: []string{"bogus"}})
	assert.ErrorContains(t, err, "scope_known")
	_, err = CreateForRepo(ctx, owner, repo, Options{Name: "none"})
	assert.ErrorContains(t, err, "scope_required")
}

// TestCreateRegistryScopeNeedsDoerPackageMode: A-138, a registry scope needs the doer's package mode on the owner of
// the repository (contract S43b section 2): an administrator collaborator who is no member of a private organisation
// is refused, the organisation owner passes. The same rule holds for a Regenerate of the owner's token (A-326).
func TestCreateRegistryScopeNeedsDoerPackageMode(t *testing.T) {
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false) // the regeneration writes a token hash
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // org3's private repo3
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})      // owner of org3
	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 10})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	org.Visibility = structs.VisibleTypePrivate
	_, err := db.GetEngine(ctx).ID(org.ID).Cols("visibility").Update(org)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repo.ID, UserID: outsider.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, repo, outsider.ID))
	mode, err := ownerPackageMode(ctx, org, outsider)
	require.NoError(t, err)
	require.Equal(t, perm.AccessModeNone, mode, "precondition: no package access on the owner")

	_, err = CreateForRepo(ctx, outsider, repo, Options{Name: "w", Scopes: []string{"write_package_registry"}})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "no_grant_above_doer")
	_, err = CreateForRepo(ctx, outsider, repo, Options{Name: "r", Scopes: []string{"read_container_registry"}})
	assert.ErrorContains(t, err, "no_grant_above_doer")
	_, err = CreateForRepo(ctx, outsider, repo, Options{Name: "code", Scopes: []string{"read_repository"}})
	require.NoError(t, err, "repository scopes are unchanged")
	ow, err := CreateForRepo(ctx, owner, repo, Options{Name: "ow", Scopes: []string{"write_package_registry", "write_container_registry"}})
	require.NoError(t, err)

	regenerated := func() int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(ActionDeployTokenRegenerate)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	tokenHash := func() string {
		k := unittest.AssertExistsAndLoadBean(t, &deploykey_model.DeployKey{ID: ow.Key.ID})
		return k.TokenHash
	}
	hashBefore := tokenHash()
	_, err = Regenerate(ctx, outsider, repo, ow.Key.ID)
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "no_grant_above_doer")
	assert.EqualValues(t, 0, regenerated(), "a refused regeneration records no event")
	assert.True(t, hashBefore == tokenHash(), "a refused regeneration keeps the token") // never print the hash
	_, err = Regenerate(ctx, owner, repo, ow.Key.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, regenerated(), "control: the owner's regeneration is recorded")

	// X21a finding 17: a marked instance owner gets no package mode from the administrator flag
	outsider.IsAdmin = true
	require.NoError(t, db.Insert(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeInstance,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: outsider.ID, RoleKey: slithub_role_model.KeyInstanceOwnerMark, CreatedBy: 2}))
	require.True(t, slithub_role_model.BarredInstanceOwner(ctx, outsider, repo.OwnerID), "precondition: barred")
	_, err = CreateForRepo(ctx, outsider, repo, Options{Name: "bar-code", Scopes: []string{"read_repository"}})
	require.NoError(t, err, "control: the repository administrator creates a code token")
	_, err = CreateForRepo(ctx, outsider, repo, Options{Name: "bar-reg", Scopes: []string{"read_package_registry"}})
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "no_grant_above_doer")
}

func TestAuditWithoutToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	tok, err := CreateForRepo(ctx, owner, repo, Options{Name: "gitlab-deploy-token", Scopes: []string{"read_repository"}})
	require.NoError(t, err)
	require.NoError(t, DeleteForRepo(ctx, owner, repo, tok.Key.ID))
	for _, a := range []audit_model.Action{ActionDeployTokenCreate, ActionDeployTokenDelete} {
		var es []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(a)).Find(&es))
		require.Len(t, es, 1, string(a))
		assert.Equal(t, repo.ID, es[0].ScopeID)
		assert.NotContains(t, es[0].Metadata, tok.Key.Token)
		assert.NotContains(t, es[0].Metadata, "gdt_")
		assert.Contains(t, es[0].Metadata, "read_repository")
	}
}

// TestDoerCheckBothRoutes: CreateForRepo and CreateFromKeysRoute make the same doer checks (contract X16h 4.1): a
// write token needs code write, a read token code read (A-138); a refusal stores nothing and records no event.
func TestDoerCheckBothRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // private, organisation 3
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	grant := func(uid int64, base string) *user_model.User {
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
		r, err := slithub_role.CreateRole(ctx, admin, slithub_role.RepoScope(repo), slithub_role.CreateOptions{Name: "dt-" + base, BaseRole: base, Permissions: []string{slithub_role_model.PermManageDeployTokens}})
		require.NoError(t, err)
		require.NoError(t, slithub_role.Assign(ctx, admin, slithub_role.RepoScope(repo), slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: u.Name}, slithub_role.RoleRef{ID: r.ID}))
		return u
	}
	reporter, guest, developer := grant(8, "reporter"), grant(10, "guest"), grant(12, "developer")
	repoAdmin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	codeAccess := func(u *user_model.User) (bool, bool) {
		p, err := access_model.GetDoerRepoPermission(ctx, repo, u)
		require.NoError(t, err)
		return p.CanRead(unit.TypeCode), p.CanWrite(unit.TypeCode)
	}
	events := func() int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(ActionDeployTokenCreate)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	stored := func(name string) *deploykey_model.DeployKey {
		k, has, err := db.Get[deploykey_model.DeployKey](ctx, builder.Eq{"repo_id": repo.ID, "name": name})
		require.NoError(t, err)
		if !has {
			return nil
		}
		return k
	}
	scopes := map[perm.AccessMode]string{perm.AccessModeWrite: "write_repository", perm.AccessModeRead: "read_repository"}

	for _, row := range []struct {
		doer        *user_model.User
		read, write bool
		mode        perm.AccessMode
		served      bool
	}{
		{reporter, true, false, perm.AccessModeWrite, false},
		{reporter, true, false, perm.AccessModeRead, true},
		{guest, false, false, perm.AccessModeRead, false},
		{developer, true, true, perm.AccessModeWrite, true},
		{repoAdmin, true, true, perm.AccessModeWrite, true},
	} {
		r, w := codeAccess(row.doer)
		require.Equal(t, row.read, r, "fixture: code read of %s", row.doer.Name)
		require.Equal(t, row.write, w, "fixture: code write of %s", row.doer.Name)
		for i, create := range []func(name string) error{
			func(name string) error {
				_, err := CreateForRepo(ctx, row.doer, repo, Options{Name: name, Scopes: []string{scopes[row.mode]}})
				return err
			},
			func(name string) error {
				_, err := CreateFromKeysRoute(ctx, row.doer, repo, name, row.mode, nil)
				return err
			},
		} {
			name := fmt.Sprintf("%s-%s-%d", row.doer.Name, scopes[row.mode], i)
			before := events()
			err := create(name)
			if !row.served {
				assert.Equal(t, http.StatusForbidden, status(t, err), name)
				assert.ErrorContains(t, err, "no_grant_above_doer", name)
				assert.Nil(t, stored(name), "nothing stored: %s", name)
				assert.Equal(t, before, events(), "no event: %s", name)
				continue
			}
			require.NoError(t, err, name)
			k := stored(name)
			require.NotNil(t, k, name)
			assert.Equal(t, row.mode, k.Mode, name)
			assert.Equal(t, before+1, events(), name)
		}
	}
}
