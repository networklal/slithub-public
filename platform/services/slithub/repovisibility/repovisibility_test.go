// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repovisibility

import (
	"context"
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func load(t *testing.T, id int64) *repo_model.Repository {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
}

func stored(t *testing.T, id int64) model.Level {
	internal, err := model.Stored(t.Context(), id)
	require.NoError(t, err)
	switch {
	case load(t, id).IsPrivate:
		require.False(t, internal, "a private repository keeps no row")
		return model.Private
	case internal:
		return model.Internal
	}
	return model.Public
}

// repo1 is a public repository of user2.
func TestChange(t *testing.T) {
	unittest.PrepareTestEnv(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	defer func() { require.NoError(t, model.DeleteRepoRows(t.Context(), 1)) }()
	for _, target := range []model.Level{model.Public, model.Internal, model.Private, model.Public, model.Private, model.Internal, model.Public} {
		require.NoError(t, Change(t.Context(), owner, load(t, 1), target), target)
		assert.Equal(t, target, stored(t, 1))
	}
	assert.Zero(t, load(t, 1).NumStars)
	assert.Zero(t, load(t, 1).NumWatches)
}

// repo11 is a fork of the public repo10: making repo10 private detaches it; one audit event names both levels.
func TestChangeDetachAuditNoop(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	events := func() (out []*audit_model.Event) {
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ? AND scope_id = ?", audit_model.RepositoryVisibility, 10).Find(&out))
		return out
	}
	require.NoError(t, Change(t.Context(), admin, load(t, 10), model.Public))
	assert.Empty(t, events(), "a no-op writes nothing")

	require.True(t, load(t, 11).IsFork)
	require.NoError(t, Change(t.Context(), admin, load(t, 10), model.Private))
	assert.False(t, load(t, 11).IsFork)
	got := events()
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Metadata, `"visibility":"private"`)
	assert.Contains(t, got[0].Metadata, `"before":"public"`)
}

func TestChangeRowFailureKeepsLevel(t *testing.T) {
	unittest.PrepareTestEnv(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	defer test.MockVariableValue(&setInternal, func(context.Context, int64, bool) error { return errors.New("injected") })()
	repo := load(t, 2) // private
	require.True(t, repo.IsPrivate)
	require.Error(t, Change(t.Context(), owner, repo, model.Internal))
	assert.True(t, repo.IsPrivate)
	assert.Equal(t, model.Private, stored(t, 2))
	exported, err := git.IsRepoFileExist(t.Context(), repo, "git-daemon-export-ok")
	require.NoError(t, err)
	assert.False(t, exported)
}

func TestChangeRefusals(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	err := Check(t.Context(), admin, load(t, 1), model.Level("secret"))
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)

	// repo40 belongs to the private organisation privated_org
	err = Check(t.Context(), admin, load(t, 40), model.Public)
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule group_ceiling")

	// repo11 is a fork of repo10
	require.NoError(t, model.SetInternal(t.Context(), 10, true))
	defer func() { require.NoError(t, model.DeleteRepoRows(t.Context(), 10)) }()
	err = Check(t.Context(), admin, load(t, 11), model.Public)
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule fork_ceiling")
	assert.NoError(t, Check(t.Context(), admin, load(t, 11), model.Private))

	// force_private binds everyone but a site administrator
	defer test.MockVariableValue(&setting.Repository.ForcePrivate, true)()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	err = Check(t.Context(), owner, load(t, 2), model.Public)
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule force_private")

	// the owner-only policy of org3 answers 403 to another user
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposVisibilityChange, Value: registry.ReposOwners}})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	err = Check(t.Context(), other, load(t, 3), model.Public)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule repos.visibility_change")
}
