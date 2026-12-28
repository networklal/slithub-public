// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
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
)

// prepareRefusalFixture loads the fixtures, resets the audit chain and returns the private organisation repo 3 with
// its owner (user 2). Synthetic users and a sealed fixture key only (U-39).
func prepareRefusalFixture(t *testing.T) (*repo_model.Repository, *user_model.User) {
	t.Helper()
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false) // the regeneration writes a token hash
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "x17s-refusal-test-fixture"))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	org.Visibility = structs.VisibleTypePrivate
	_, err := db.GetEngine(ctx).ID(org.ID).Cols("visibility").Update(org)
	require.NoError(t, err)
	return repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
}

func countAuditEvents(t *testing.T, action audit_model.Action) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// tokenRows reads the key and the side row of a token, to compare before and after a refusal.
func tokenRows(t *testing.T, keyID int64) (*deploykey_model.DeployKey, *deploytoken_model.Side) {
	t.Helper()
	key := unittest.AssertExistsAndLoadBean(t, &deploykey_model.DeployKey{ID: keyID})
	side, err := deploytoken_model.GetByKey(t.Context(), keyID)
	require.NoError(t, err)
	require.NotNil(t, side)
	return key, side
}

// TestRegenerateRegistryRefusalNamesRule: A-138, A-326. Regenerating a token with a registry scope needs the doer's
// package mode on the owner; the refusal is the typed 403 naming the scope and the rule, not only the shared rule
// text, and it writes nothing.
func TestRegenerateRegistryRefusalNamesRule(t *testing.T) {
	repo, owner := prepareRefusalFixture(t)
	ctx := t.Context()
	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 10})
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repo.ID, UserID: outsider.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, repo, outsider.ID))
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	mode, err := ownerPackageMode(ctx, org, outsider)
	require.NoError(t, err)
	require.Equal(t, perm.AccessModeNone, mode, "precondition: no package access on the owner")

	for _, tc := range []struct{ scope, want string }{
		{"write_package_registry", "scopes: rule no_grant_above_doer: write_package_registry needs package write access on the owner of the repository"},
		{"read_container_registry", "scopes: rule no_grant_above_doer: read_container_registry needs package read access on the owner of the repository"},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			created, err := CreateForRepo(ctx, owner, repo, Options{Name: "reg-" + tc.scope, Scopes: []string{tc.scope}})
			require.NoError(t, err)
			keyBefore, sideBefore := tokenRows(t, created.Key.ID)
			events := countAuditEvents(t, ActionDeployTokenRegenerate)

			got, err := Regenerate(ctx, outsider, repo, created.Key.ID)
			refusal, ok := AsError(err)
			require.True(t, got == nil && ok, "a typed refusal, got %v", err)
			assert.Equal(t, http.StatusForbidden, refusal.Status)
			assert.Equal(t, tc.want, refusal.Msg, "the refusal names the registry scope and the rule")
			assert.NotEqual(t, errAboveDoer.Msg, refusal.Msg, "not the shared code rule text")

			keyAfter, sideAfter := tokenRows(t, created.Key.ID)
			assert.Equal(t, keyBefore, keyAfter, "the token row is unchanged")
			assert.Equal(t, sideBefore, sideAfter, "the side row is unchanged")
			assert.Equal(t, events, countAuditEvents(t, ActionDeployTokenRegenerate), "a refusal records no event")
		})
	}
}

// TestRegenerateWikiRefusalWritesNothing: contract X17o on the regeneration path. The wiki is enabled, the doer holds
// the code and the manager role but not the wiki mode the token reaches: refused, nothing written, no success event.
func TestRegenerateWikiRefusalWritesNothing(t *testing.T) {
	repo, owner := prepareRefusalFixture(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // writes through team2 of org3
	role, err := slithub_role.CreateRole(ctx, admin, slithub_role.RepoScope(repo), slithub_role.CreateOptions{Name: "dt-minimal", BaseRole: "minimal", Permissions: []string{slithub_role_model.PermManageDeployTokens}})
	require.NoError(t, err)
	require.NoError(t, slithub_role.Assign(ctx, admin, slithub_role.RepoScope(repo), slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: doer.Name}, slithub_role.RoleRef{ID: role.ID}))
	require.NoError(t, repo.LoadUnits(ctx))
	require.True(t, repo.UnitEnabled(ctx, unit.TypeWiki), "precondition: the wiki is enabled")

	reserved, err := CreateForRepo(ctx, owner, repo, Options{Name: deploytoken_model.ReservedName, Scopes: []string{"write_repository"}})
	require.NoError(t, err)
	readOnly, err := CreateForRepo(ctx, owner, repo, Options{Name: "wiki-read", Scopes: []string{"read_repository"}})
	require.NoError(t, err)

	setWiki := func(mode perm.AccessMode) {
		t.Helper()
		var row organization.TeamUnit
		found, err := db.GetEngine(ctx).Where("team_id = ? AND type = ?", 2, unit.TypeWiki).Get(&row)
		require.NoError(t, err)
		require.True(t, found, "fixture: team2 has a wiki unit row")
		row.AccessMode = mode
		_, err = db.GetEngine(ctx).ID(row.ID).Cols("access_mode").Update(&row)
		require.NoError(t, err)
		// a unit's mode is the larger of its row and the team mode (UnitAccessModeEx), so lower the team mode too; the code unit row keeps write
		_, err = db.GetEngine(ctx).ID(2).Cols("authorize").Update(&organization.Team{AccessMode: mode})
		require.NoError(t, err)
	}
	for _, tc := range []struct {
		name  string
		token *Token
		wiki  perm.AccessMode
		want  *Error
	}{
		{"write token, wiki read", reserved, perm.AccessModeRead, errWikiAboveDoer},
		{"read token, wiki none", readOnly, perm.AccessModeNone, errWikiReadAboveDoer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setWiki(tc.wiki)
			p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
			require.NoError(t, err)
			require.True(t, p.UnitAccessMode(unit.TypeCode) >= perm.AccessModeWrite, "precondition: code allowed")
			require.Equal(t, tc.wiki, p.UnitAccessMode(unit.TypeWiki), "precondition: wiki mode of the doer")
			keyBefore, sideBefore := tokenRows(t, tc.token.Key.ID)
			events := countAuditEvents(t, ActionDeployTokenRegenerate)

			got, err := Regenerate(ctx, doer, repo, tc.token.Key.ID)
			refusal, ok := AsError(err)
			require.True(t, got == nil && ok, "a typed refusal, got %v", err)
			assert.True(t, refusal == tc.want && refusal.Status == http.StatusForbidden, "the wiki rule refuses: %v", refusal)

			keyAfter, sideAfter := tokenRows(t, tc.token.Key.ID)
			assert.Equal(t, keyBefore, keyAfter, "the token row is unchanged")
			assert.Equal(t, sideBefore, sideAfter, "the side row is unchanged")
			assert.Equal(t, events, countAuditEvents(t, ActionDeployTokenRegenerate), "no success event")
			assert.EqualValues(t, 0, countAuditEvents(t, ActionDeployTokenRegenerate), "no regeneration event at all")
		})
	}
}
