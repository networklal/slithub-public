// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-04-016

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/container"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	slithub_dirgroup "gitea.dev/services/slithub/dirgroup"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPeriodicSyncEndsDirGroupGrant (contract X13 4.8, D-112): the periodic sync replaces the directory-group
// memberships with the groups it reports, only when the source has GroupsEnabled.
func TestPeriodicSyncEndsDirGroupGrant(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, 'ldap-x13', ?, ?, '{}', 1, 1)", auth.LDAP, true, true)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = 'ldap-x13'").Cols("id").Get(&src)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "Devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, slithub_dirgroup.Sync(ctx, u, src, []string{"devs"}))
	members := func() int64 {
		n, err := db.GetEngine(ctx).Count(new(slithub_role_model.DirMember))
		require.NoError(t, err)
		return n
	}
	events := func() int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(slithub_dirgroup.ActionDirmapSet)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	require.EqualValues(t, 1, members())
	base := events()

	source := &Source{GroupsEnabled: true}
	source.AuthSource = &auth.Source{ID: src, Name: "ldap-x13"}
	source.slithubSyncDirGroups(ctx, u, &SearchResult{SlithubDirGroups: container.SetOf("Devs")})
	assert.EqualValues(t, 1, members(), "the mapped name kept: nothing changes")
	assert.Equal(t, base, events())

	off := &Source{GroupsEnabled: false}
	off.AuthSource = source.AuthSource
	off.slithubSyncDirGroups(ctx, u, &SearchResult{SlithubDirGroups: container.Set[string]{}})
	assert.EqualValues(t, 1, members(), "GroupsEnabled false: nothing changes")

	source.slithubSyncDirGroups(ctx, u, &SearchResult{SlithubDirGroups: container.Set[string]{}})
	assert.EqualValues(t, 0, members(), "BR-IAM-04-016 an empty report ends the directory-group grant")
	assert.Equal(t, base+1, events(), "one role_dirmap_set")
}

// TestSearchEntriesDirGroupsAsSignIn (contract X16 4.6, X15-25, D-160): the periodic sync computes the
// directory-group set as the sign-in does.
func TestSearchEntriesDirGroupsAsSignIn(t *testing.T) {
	full := container.SetOf("cn=devs", "cn=ops")
	list := func(apply bool) container.Set[string] {
		assert.True(t, apply, "the sign-in lists with the group filter applied")
		return full
	}
	nested := func(g container.Set[string]) container.Set[string] {
		out := container.SetOf(g.Values()...)
		out.Add("cn=parent")
		return out
	}
	got := (&Source{GroupsEnabled: true}).slithubDirGroupSet(nil, list, nested)
	assert.ElementsMatch(t, []string{"cn=devs", "cn=ops", "cn=parent"}, got.Values(), "no filter: the nested full set")

	filtered := container.SetOf("cn=devs")
	got = (&Source{GroupsEnabled: true, GroupFilter: "(cn=devs)"}).slithubDirGroupSet(filtered, func(bool) container.Set[string] {
		t.Fatal("a filtered set is not listed again")
		return nil
	}, nested)
	assert.Equal(t, filtered, got, "with a filter the filtered set is returned unchanged")

	t.Run("BR-IAM-04-016 the periodic LDAP sync Source.Sync ends a directory-group grant of a user whose group left the directory", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		ctx := t.Context()
		t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
		for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
			_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, 'ldap-x16', ?, ?, '{}', 1, 1)", auth.LDAP, true, true)
		require.NoError(t, err)
		var src int64
		_, err = db.GetEngine(ctx).Table("login_source").Where("name = 'ldap-x16'").Cols("id").Get(&src)
		require.NoError(t, err)
		g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "Devs", 1)
		require.NoError(t, err)
		_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
		require.NoError(t, err)
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		require.NoError(t, slithub_dirgroup.Sync(ctx, u, src, []string{"devs"}))
		count := func() int64 {
			n, err := db.GetEngine(ctx).Count(new(slithub_role_model.DirMember))
			require.NoError(t, err)
			return n
		}
		require.EqualValues(t, 1, count())

		source := &Source{GroupsEnabled: true}
		source.AuthSource = &auth.Source{ID: src, Name: "ldap-x16"}
		left := source.slithubDirGroupSet(nil, func(bool) container.Set[string] { return container.Set[string]{} }, func(g container.Set[string]) container.Set[string] { return g })
		source.slithubSyncDirGroups(ctx, u, &SearchResult{Groups: container.SetOf("Devs"), SlithubDirGroups: left})
		assert.EqualValues(t, 0, count(), "the group left the directory: the grant ends")
	})
}
