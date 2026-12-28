// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secalert

import (
	"testing"

	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: repo 4 has user 4 as a write collaborator; user 1 is a site administrator; user 8 has no grant there.
func levelOf(t *testing.T, repoID, uid int64) Level {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, u)
	require.NoError(t, err)
	l, err := ViewLevel(t.Context(), repo, u, p)
	require.NoError(t, err)
	return l
}

func TestViewLevel(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assert.Equal(t, LevelManage, levelOf(t, 4, 1))
	assert.Equal(t, LevelOwn, levelOf(t, 4, 4))
	assert.Equal(t, LevelNone, levelOf(t, 4, 8))
	_, err := slithub_role_model.SetAssignment(t.Context(), &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 4,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 8, RoleKey: slithub_role_model.KeySecurityManager, CreatedBy: 1})
	require.NoError(t, err)
	assert.Equal(t, LevelManage, levelOf(t, 4, 8))
	_, err = slithub_role_model.SetAssignment(t.Context(), &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 4,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 8, RoleKey: slithub_role_model.KeyTriage, CreatedBy: 1})
	require.NoError(t, err)
	assert.Equal(t, LevelNone, levelOf(t, 4, 8))
}

func TestFindAlertsOwnFilter(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, CreateAlert(ctx, &Alert{RepoID: 4, State: StateOpen, Kind: KindDetected, Path: "a.txt", AuthorID: 4}))
	require.NoError(t, CreateAlert(ctx, &Alert{RepoID: 4, State: StateOpen, Kind: KindDetected, Path: "b.txt", AuthorID: 5}))
	require.NoError(t, CreateAlert(ctx, &Alert{RepoID: 4, State: StateOpen, Kind: KindManual, Title: "m"}))
	own, n, err := FindAlerts(ctx, FindOptions{RepoID: 4, AuthorID: 4})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, "a.txt", own[0].Path)
	_, n, err = FindAlerts(ctx, FindOptions{RepoID: 4, ListOptions: db.ListOptions{Page: 1, PageSize: 2}})
	require.NoError(t, err)
	assert.EqualValues(t, 3, n)
	has, err := Exists(ctx, 4, "", "a.txt", "")
	require.NoError(t, err)
	assert.True(t, has)
}

func TestUpdateStateOtherRepo(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a := &Alert{RepoID: 4, State: StateOpen, Kind: KindManual, Title: "m"}
	require.NoError(t, CreateAlert(ctx, a))
	_, err := GetAlert(ctx, 1, a.ID)
	assert.ErrorIs(t, err, ErrAlertNotExist)
	other := *a
	other.RepoID = 1
	require.NoError(t, UpdateState(ctx, &other, StateResolved, 1))
	got, err := GetAlert(ctx, 4, a.ID)
	require.NoError(t, err)
	assert.Equal(t, StateOpen, got.State)
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, CreateAlert(ctx, &Alert{RepoID: 4, State: StateOpen, Kind: KindManual, Title: "m"}))
	prev, err := SetSetting(ctx, &Setting{RepoID: 4, SecretScanning: true, UpdatedBy: 1})
	require.NoError(t, err)
	assert.False(t, prev)
	prev, err = SetSetting(ctx, &Setting{RepoID: 4, SecretScanning: false, UpdatedBy: 1})
	require.NoError(t, err)
	assert.True(t, prev)
	require.NoError(t, DeleteRepoRows(ctx, 4))
	_, n, err := FindAlerts(ctx, FindOptions{RepoID: 4})
	require.NoError(t, err)
	assert.Zero(t, n)
	s, err := GetSetting(ctx, 4)
	require.NoError(t, err)
	assert.False(t, s.SecretScanning)
	unittest.AssertCount(t, &Setting{}, 0)
}
