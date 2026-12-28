// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package source // slithub: BR-IAM-04-016

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/container"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuthSignInDoesNotSyncDirGroupsOfOtherSource: SyncGroupsToTeams, which OAuth2 sign-ins call, leaves the
// directory-group memberships of the user's LDAP source alone whatever groups claim it carries (X12a 4.8).
func TestOAuthSignInDoesNotSyncDirGroupsOfOtherSource(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (2, 'ldap-x12a', ?, ?, '{}', 1, 1)", true, false)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = 'ldap-x12a'").Cols("id").Get(&src)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "Devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	u.LoginSource = src
	_, _, err = slithub_role_model.SetDirMembers(ctx, u.ID, src, []string{"devs"})
	require.NoError(t, err)

	for _, groups := range []container.Set[string]{container.SetOf[string](), container.SetOf("Devs", "other")} {
		require.NoError(t, SyncGroupsToTeams(ctx, u, groups, nil, true))
		unittest.AssertCount(t, &slithub_role_model.DirMember{DirgroupID: g.ID, UserID: u.ID}, 1)
		n, err := db.GetEngine(ctx).Where("action = ?", "role_dirmap_set").Count(new(audit_model.Event))
		require.NoError(t, err)
		assert.Zero(t, n)
	}
}
