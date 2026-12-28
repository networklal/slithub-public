// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package dirgroup

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	_ "gitea.dev/services/auth/source/oauth2" // registers the OAuth2 source config
	_ "gitea.dev/services/auth/source/saml"   // registers the SAML source config

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func prepare(t *testing.T) int64 {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (64, 'saml-t', ?, ?, '{}', 1, 1)", true, false)
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(t.Context()).Table("login_source").Where("name = 'saml-t'").Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

func events(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionDirmapSet)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func TestSyncNoMapNoop(t *testing.T) {
	src := prepare(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	require.NoError(t, Sync(t.Context(), u, src, []string{"devs"}))
	assert.Zero(t, events(t))
	unittest.AssertCount(t, &slithub_role_model.DirMember{}, 0)
}

func TestSyncAddsAndDrops(t *testing.T) {
	src := prepare(t)
	ctx := t.Context()
	// D-148 precondition (A-154): an organisation-scope directory-group row reaches members only
	_, err := db.GetEngine(ctx).Exec("INSERT INTO org_user (uid, org_id, is_public) VALUES (8, 3, ?)", false)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "Devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	require.NoError(t, Sync(ctx, u, src, []string{"DEVS", "other"}))
	assert.EqualValues(t, 1, events(t))
	gr, err := slithub_role_model.ResolveOrgRole(ctx, 3, 8)
	require.NoError(t, err)
	assert.True(t, gr.Found)
	require.NoError(t, Sync(ctx, u, src, []string{"devs"}))
	assert.EqualValues(t, 1, events(t), "no event when nothing changed")
	require.NoError(t, Sync(ctx, u, src, nil))
	assert.EqualValues(t, 2, events(t))
	gr, err = slithub_role_model.ResolveOrgRole(ctx, 3, 8)
	require.NoError(t, err)
	assert.False(t, gr.Found)
}

func TestSyncSAMLSplitsValues(t *testing.T) {
	assert.Equal(t, []string{"a", "b c", "d"}, SplitGroups(" a \n\nb c\n d\n"))
	assert.Empty(t, SplitGroups(""))
}

// X12a 4.8: a source that is not LDAP, DLDAP or SAML never writes directory-group memberships.
func TestSyncRefusesNonDirectorySource(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (6, 'oauth-t', ?, ?, '{}', 1, 1)", true, false)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = 'oauth-t'").Cols("id").Get(&src)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "Devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	require.NoError(t, Sync(ctx, u, src, []string{"devs"}))
	assert.Zero(t, events(t))
	unittest.AssertCount(t, &slithub_role_model.DirMember{}, 0)
}
