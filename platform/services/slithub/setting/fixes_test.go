// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org17 becomes a subgroup of org3; user2 owns org3 and is only in a write team of org17.
func org17UnderOrg3(t *testing.T) {
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
}

func repoRowCount(t *testing.T, repoID int64) int64 {
	n, err := db.GetEngine(t.Context()).Where("scope_kind = ? AND scope_id = ?", "repo", repoID).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	return n
}

// TestUnsetMany (X-12): one call, one event per deleted row; a lock above one key keeps all rows.
func TestUnsetMany(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	s := repoScope(t, 1)
	keys := []string{registry.KeyPushBranchNamePattern, registry.KeyPushCommitMessagePattern, registry.KeyPushForbiddenFileNames}
	set := func() {
		for _, k := range keys {
			_, err := Set(ctx, admin, s, k, "^x")
			require.NoError(t, err)
		}
	}
	set()
	require.NoError(t, UnsetMany(ctx, admin, s, keys))
	assert.Len(t, events(t, ActionUnset), 3)
	assert.Zero(t, repoRowCount(t, s.ID))

	set()
	_, err := Lock(ctx, admin, ScopeInstance(), keys[1])
	require.NoError(t, err)
	err = UnsetMany(ctx, admin, s, keys)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
	assert.Equal(t, int64(3), repoRowCount(t, s.ID))
	assert.Len(t, events(t, ActionUnset), 3)
}

// TestRepoScopeGroupOwner (X-13): an owner of an ancestor group writes a repo-scope entry of a subgroup's repository.
func TestRepoScopeGroupOwner(t *testing.T) {
	prepare(t)
	org17UnderOrg3(t)
	s := repoScope(t, 23) // org17/big_test_public_4
	require.Equal(t, []int64{3}, s.Groups)
	_, err := Set(t.Context(), user(t, 2), s, viewKey, float64(5))
	require.NoError(t, err)
}

// TestLockRecheckGroups (X-13): a lock row at an ancestor group committed after the cache read refuses the write.
func TestLockRecheckGroups(t *testing.T) {
	prepare(t)
	org17UnderOrg3(t)
	ctx := t.Context()
	require.NoError(t, slithub_setting_model.Upsert(ctx, &slithub_setting_model.Setting{
		ScopeKind: string(registry.ScopeOrg), ScopeID: 3, SettingKey: viewKey, Value: "90", Locked: true,
	}))
	_, err := Set(ctx, user(t, 2), ScopeOfOrg(user(t, 17)), viewKey, float64(7))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
}

// TestPushLockRefusesRepoAdmin (A-18): a repository administrator (user28 through admin team 12 on org3/repo3)
// is refused under an organisation lock (409 locked) and on the admin_only push.max_file_size_mb (403).
func TestPushLockRefusesRepoAdmin(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: 12, RepoID: 3}))
	admin, repoAdmin := user(t, 1), user(t, 28)
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.NoError(t, access_model.RecalculateTeamAccesses(ctx, repo3, 0)) // X7-02: what upstream's team-repository add does
	perm, err := access_model.GetDoerRepoPermission(ctx, repo3, repoAdmin)
	require.NoError(t, err)
	require.True(t, perm.IsAdmin(), "fixture: user28 administers repo3 through team 12")
	_, err = Lock(ctx, admin, ScopeOfOrg(user(t, 3)), registry.KeyPushCommitMessagePattern)
	require.NoError(t, err)

	s := repoScope(t, 3)
	_, err = Set(ctx, repoAdmin, s, registry.KeyPushCommitMessagePattern, "^x")
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
	_, err = Set(ctx, repoAdmin, s, registry.KeyPushMaxFileSizeMB, float64(1))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule admin_only")
}
