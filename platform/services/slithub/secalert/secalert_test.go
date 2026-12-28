// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secalert

import (
	"strings"
	"testing"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/secalert"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
	"gitea.dev/services/slithub/pushrule"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: repo 4 has user 4 as a write collaborator; user 1 is a site administrator.
func load(t *testing.T, repoID, uid int64) (*repo_model.Repository, *user_model.User, access_model.Permission) {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, u)
	require.NoError(t, err)
	return repo, u, p
}

func scanningOn(t *testing.T, repo *repo_model.Repository) {
	t.Helper()
	_, err := model.SetSetting(t.Context(), &model.Setting{RepoID: repo.ID, SecretScanning: true})
	require.NoError(t, err)
}

func TestDetectOffRunsNoGit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, _, _ := load(t, 4, 4)
	never := func(string, int) ([]pushrule.Finding, error) { t.Fatal("scanned with scanning off"); return nil, nil }
	require.NoError(t, detect(t.Context(), repo, false, 4, []string{"abc"}, never))
	scanningOn(t, repo)
	require.NoError(t, detect(t.Context(), repo, true, 4, []string{"abc"}, never)) // wiki push
}

func TestDetectSkipsWhenRejectOn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, admin, _ := load(t, 4, 1)
	scanningOn(t, repo)
	rs, err := slithub_setting.ScopeOfRepo(t.Context(), repo)
	require.NoError(t, err)
	_, err = slithub_setting.Set(t.Context(), admin, rs, registry.KeyPushRejectSecrets, true)
	require.NoError(t, err)
	defer func() { require.NoError(t, slithub_setting.Unset(t.Context(), admin, rs, registry.KeyPushRejectSecrets)) }()
	rules, _, _, err := pushrule.Load(t.Context(), repo)
	require.NoError(t, err)
	require.True(t, rules.RejectSecrets)
	never := func(string, int) ([]pushrule.Finding, error) { t.Fatal("scanned with push.reject_secrets on"); return nil, nil }
	require.NoError(t, detect(t.Context(), repo, false, 4, []string{"abc"}, never))
}

func TestDetectAuthorIsPusherAndTitleOmitsPath(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, _, _ := load(t, 4, 4)
	scanningOn(t, repo)
	find := func(string, int) ([]pushrule.Finding, error) {
		return []pushrule.Finding{{Commit: "c1", Path: "dir/secret.txt", Pattern: "aws_access_key_id"}}, nil
	}
	require.NoError(t, detect(t.Context(), repo, false, 4, []string{"abc", "0000"}, find))
	require.NoError(t, detect(t.Context(), repo, false, 4, []string{"abc"}, find)) // stored once
	as, n, err := model.FindAlerts(t.Context(), model.FindOptions{RepoID: 4})
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	assert.EqualValues(t, 4, as[0].AuthorID)
	assert.Equal(t, "aws_access_key_id detected", as[0].Title)
	assert.False(t, strings.Contains(as[0].Title, "secret.txt"))
	assert.Equal(t, model.KindDetected, as[0].Kind)
}

func TestDetectPushMax(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, admin, _ := load(t, 4, 1)
	scanningOn(t, repo)
	_, err := slithub_setting.Set(t.Context(), admin, slithub_setting.ScopeInstance(), registry.KeySecretAlertsPushMax, int64(1))
	require.NoError(t, err)
	defer func() { require.NoError(t, slithub_setting.Unset(t.Context(), admin, slithub_setting.ScopeInstance(), registry.KeySecretAlertsPushMax)) }()
	find := func(_ string, limit int) ([]pushrule.Finding, error) {
		assert.Equal(t, 2, limit)
		return []pushrule.Finding{{Commit: "c", Path: "a", Pattern: "p"}, {Commit: "c", Path: "b", Pattern: "p"}}, nil
	}
	require.NoError(t, detect(t.Context(), repo, false, 4, []string{"abc"}, find))
	_, n, err := model.FindAlerts(t.Context(), model.FindOptions{RepoID: 4})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestCreateValidationAndRoles(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, admin, ap := load(t, 4, 1)
	_, writer, wp := load(t, 4, 4)
	_, err := Create(t.Context(), admin, repo, ap, "", "")
	assert.ErrorIs(t, err, errTitleReq)
	_, err = Create(t.Context(), admin, repo, ap, strings.Repeat("x", 256), "")
	assert.ErrorIs(t, err, errTitleMax)
	_, err = Create(t.Context(), admin, repo, ap, "t", "gone")
	assert.ErrorIs(t, err, errState)
	a, err := Create(t.Context(), admin, repo, ap, " kept as sent ", "")
	require.NoError(t, err)
	assert.Equal(t, " kept as sent ", a.Title)
	assert.Empty(t, a.Path)
	assert.Equal(t, model.StateOpen, a.State)

	_, err = Create(t.Context(), writer, repo, wp, "t", "")
	assert.ErrorIs(t, err, ErrManage)
	_, err = SetState(t.Context(), writer, repo, wp, a.ID, model.StateDismissed)
	assert.ErrorIs(t, err, ErrManage)
	on := true
	_, err = SetSettings(t.Context(), writer, repo, wp, &on)
	assert.ErrorIs(t, err, ErrManage)
	_, err = SetSettings(t.Context(), admin, repo, ap, nil)
	assert.ErrorIs(t, err, errScanReq)
	got, err := SetState(t.Context(), admin, repo, ap, a.ID, model.StateDismissed)
	require.NoError(t, err)
	assert.Equal(t, model.StateDismissed, got.State)
	_, err = SetState(t.Context(), admin, repo, ap, a.ID+1000, model.StateDismissed)
	assert.ErrorIs(t, err, model.ErrAlertNotExist)

	own, _, err := List(t.Context(), writer, repo, wp, "", model.FindOptions{}.ListOptions)
	require.NoError(t, err)
	assert.Empty(t, own) // a manual alert is never listed at Own
}
